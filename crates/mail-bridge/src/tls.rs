//! TLS 通道：非 Windows 走 `native_tls`；Windows 直接经 `windows-sys` SSPI 驱动
//! Schannel 手动校链（绝不经 `native_tls`/`schannel` 默认路径触发在线校链）。
//!
//! Windows 关键策略：
//! * `AcquireCredentialsHandleW` 强制 `SCH_CRED_MANUAL_CRED_VALIDATION`；
//! * `InitializeSecurityContextW` 强制 `ISC_REQ_MANUAL_CRED_VALIDATION`（握手期禁止
//!   Schannel 自动在线 AIA/CRL/OCSP/AuthRoot 请求绕过 SOCKS5 代理）；
//! * `SEC_E_OK` 瞬间立刻从 `SECPKG_ATTR_REMOTE_CERT_CONTEXT` 取出对端证书及其随附
//!   中间证书库（`hCertStore`），统一经离线策略校链：
//!   - `CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL`
//!   - `CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY`
//!   - `CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE`
//!   - `CERT_CHAIN_POLICY_SSL`（含原 `host` 主机名校验）
//!
//! 任一步失败即 fail closed，绝不降级为明文或跳过主机名校验。

use std::io::{self, Read, Write};

use crate::BridgeError;

#[cfg(windows)]
pub type TlsTransport<S> = Win32SchannelStream<S>;
#[cfg(not(windows))]
pub type TlsTransport<S> = native_tls::TlsStream<S>;

pub fn wrap_tls<S: Read + Write + 'static>(
    stream: S,
    host: &str,
) -> Result<TlsTransport<S>, BridgeError> {
    #[cfg(windows)]
    {
        Win32SchannelStream::connect(stream, host)
    }
    #[cfg(not(windows))]
    {
        let connector = native_tls::TlsConnector::builder()
            .build()
            .map_err(BridgeError::Tls)?;
        connector
            .connect(host, stream)
            .map_err(|err| BridgeError::TlsValidation(format!("TLS 握手/证书校验失败: {err}")))
    }
}

#[cfg(windows)]
pub fn schannel_cred_flags() -> u32 {
    use windows_sys::Win32::Security::Authentication::Identity::{
        SCH_CRED_MANUAL_CRED_VALIDATION, SCH_CRED_NO_DEFAULT_CREDS, SCH_USE_STRONG_CRYPTO,
    };
    SCH_USE_STRONG_CRYPTO | SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION
}

#[cfg(windows)]
pub fn schannel_init_flags() -> u32 {
    use windows_sys::Win32::Security::Authentication::Identity::{
        ISC_REQ_ALLOCATE_MEMORY, ISC_REQ_CONFIDENTIALITY, ISC_REQ_INTEGRITY,
        ISC_REQ_MANUAL_CRED_VALIDATION, ISC_REQ_REPLAY_DETECT, ISC_REQ_SEQUENCE_DETECT,
        ISC_REQ_STREAM, ISC_REQ_USE_SUPPLIED_CREDS,
    };
    ISC_REQ_CONFIDENTIALITY
        | ISC_REQ_INTEGRITY
        | ISC_REQ_REPLAY_DETECT
        | ISC_REQ_SEQUENCE_DETECT
        | ISC_REQ_MANUAL_CRED_VALIDATION
        | ISC_REQ_ALLOCATE_MEMORY
        | ISC_REQ_STREAM
        | ISC_REQ_USE_SUPPLIED_CREDS
}

/// Windows 离线校链的固定标志位；独立函数便于确定性单测锁定策略。
#[cfg(windows)]
pub fn offline_chain_flags() -> u32 {
    use windows_sys::Win32::Security::Cryptography::{
        CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE,
        CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY,
    };
    CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL
        | CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY
        | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE
}

#[cfg(windows)]
pub struct Win32SchannelStream<S> {
    stream: S,
    host: String,
    host_utf16: Vec<u16>,
    cred: windows_sys::Win32::Security::Credentials::SecHandle,
    has_cred: bool,
    ctxt: windows_sys::Win32::Security::Credentials::SecHandle,
    has_ctxt: bool,
    sizes: windows_sys::Win32::Security::Authentication::Identity::SecPkgContext_StreamSizes,
    enc_in: Vec<u8>,
    dec_in: Vec<u8>,
    dec_pos: usize,
    eof: bool,
}

#[cfg(windows)]
impl<S> std::fmt::Debug for Win32SchannelStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Win32SchannelStream")
            .field("host", &self.host)
            .field("has_ctxt", &self.has_ctxt)
            .finish()
    }
}

#[cfg(windows)]
impl<S> Drop for Win32SchannelStream<S> {
    fn drop(&mut self) {
        unsafe {
            if self.has_ctxt {
                windows_sys::Win32::Security::Authentication::Identity::DeleteSecurityContext(
                    &self.ctxt,
                );
                self.has_ctxt = false;
            }
            if self.has_cred {
                windows_sys::Win32::Security::Authentication::Identity::FreeCredentialsHandle(
                    &self.cred,
                );
                self.has_cred = false;
            }
        }
    }
}

#[cfg(windows)]
unsafe fn make_secbuf(
    buftype: u32,
    bytes: Option<&mut [u8]>,
) -> windows_sys::Win32::Security::Authentication::Identity::SecBuffer {
    let (pv_buffer, cb_buffer) = match bytes {
        Some(slice) => (slice.as_mut_ptr() as *mut std::ffi::c_void, slice.len() as u32),
        None => (std::ptr::null_mut(), 0),
    };
    windows_sys::Win32::Security::Authentication::Identity::SecBuffer {
        cbBuffer: cb_buffer,
        BufferType: buftype,
        pvBuffer: pv_buffer,
    }
}

/// Preserve `SECBUFFER_EXTRA` leftovers and discard already-consumed bytes.
///
/// Schannel may coalesce multiple TLS records in one read, or leave a partial
/// record in `enc_in`. Both the handshake loop and `DecryptMessage` must drain
/// exactly `len - extra_len` bytes so the leftover record survives.
#[cfg_attr(not(windows), allow(dead_code))]
fn retain_extra_bytes(buffer: &mut Vec<u8>, is_extra: bool, extra_len: usize) {
    if is_extra && extra_len <= buffer.len() {
        let consumed = buffer.len() - extra_len;
        if consumed > 0 {
            buffer.drain(..consumed);
        }
    } else {
        buffer.clear();
    }
}


#[cfg(windows)]
unsafe fn make_secbuf_desc(
    bufs: &mut [windows_sys::Win32::Security::Authentication::Identity::SecBuffer],
) -> windows_sys::Win32::Security::Authentication::Identity::SecBufferDesc {
    windows_sys::Win32::Security::Authentication::Identity::SecBufferDesc {
        ulVersion: windows_sys::Win32::Security::Authentication::Identity::SECBUFFER_VERSION,
        cBuffers: bufs.len() as u32,
        pBuffers: bufs.as_mut_ptr(),
    }
}

#[cfg(windows)]
impl<S: Read + Write> Win32SchannelStream<S> {
    fn connect(stream: S, host: &str) -> Result<Self, BridgeError> {
        use std::mem;
        use std::ptr;
        use windows_sys::Win32::Foundation::SEC_E_OK;
        use windows_sys::Win32::Security::Authentication::Identity::{
            AcquireCredentialsHandleW, SCHANNEL_CRED, SCHANNEL_CRED_VERSION, SCH_CREDENTIALS,
            SCH_CREDENTIALS_VERSION, SECPKG_CRED_OUTBOUND, TLS_PARAMETERS, UNISP_NAME_W,
        };
        use windows_sys::Win32::Security::Credentials::SecHandle;

        if host.trim().is_empty() {
            return Err(BridgeError::TlsValidation("SNI 主机名为空".to_string()));
        }

        let mut host_utf16: Vec<u16> = host.encode_utf16().collect();
        host_utf16.push(0);

        let mut cred: SecHandle = unsafe { mem::zeroed() };
        let flags = schannel_cred_flags();
        let acquired = unsafe {
            let mut tls_params: TLS_PARAMETERS = mem::zeroed();
            let mut sch_creds: SCH_CREDENTIALS = mem::zeroed();
            sch_creds.dwVersion = SCH_CREDENTIALS_VERSION;
            sch_creds.dwFlags = flags;
            sch_creds.cTlsParameters = 1;
            sch_creds.pTlsParameters = &mut tls_params;

            let status = AcquireCredentialsHandleW(
                ptr::null(),
                UNISP_NAME_W,
                SECPKG_CRED_OUTBOUND,
                ptr::null(),
                &sch_creds as *const _ as *const _,
                None,
                ptr::null(),
                &mut cred,
                ptr::null_mut(),
            );
            if status == SEC_E_OK {
                status
            } else {
                let mut legacy_cred: SCHANNEL_CRED = mem::zeroed();
                legacy_cred.dwVersion = SCHANNEL_CRED_VERSION;
                legacy_cred.dwFlags = flags;
                AcquireCredentialsHandleW(
                    ptr::null(),
                    UNISP_NAME_W,
                    SECPKG_CRED_OUTBOUND,
                    ptr::null(),
                    &legacy_cred as *const _ as *const _,
                    None,
                    ptr::null(),
                    &mut cred,
                    ptr::null_mut(),
                )
            }
        };
        if acquired != SEC_E_OK {
            return Err(BridgeError::TlsValidation(format!(
                "创建 Schannel 离线验证凭据失败 (0x{:08x})",
                acquired as u32
            )));
        }

        let mut tls = Self {
            stream,
            host: host.to_string(),
            host_utf16,
            cred,
            has_cred: true,
            ctxt: unsafe { mem::zeroed() },
            has_ctxt: false,
            sizes: unsafe { mem::zeroed() },
            enc_in: Vec::with_capacity(16 * 1024),
            dec_in: Vec::new(),
            dec_pos: 0,
            eof: false,
        };
        tls.perform_handshake(true)?;
        Ok(tls)
    }

    fn perform_handshake(&mut self, initial: bool) -> Result<(), BridgeError> {
        use std::ptr;
        use std::slice;
        use windows_sys::Win32::Foundation::{
            SEC_E_INCOMPLETE_MESSAGE, SEC_E_OK, SEC_I_CONTINUE_NEEDED,
        };
        use windows_sys::Win32::Security::Authentication::Identity::{
            FreeContextBuffer, InitializeSecurityContextW, SECBUFFER_ALERT, SECBUFFER_EMPTY,
            SECBUFFER_TOKEN,
        };

        let init_flags = schannel_init_flags();

        if initial {
            let mut outbufs = unsafe {
                [
                    make_secbuf(SECBUFFER_TOKEN, None),
                    make_secbuf(SECBUFFER_ALERT, None),
                    make_secbuf(SECBUFFER_EMPTY, None),
                ]
            };
            let mut out_desc = unsafe { make_secbuf_desc(&mut outbufs) };
            let mut attrs = 0u32;
            let status = unsafe {
                InitializeSecurityContextW(
                    &self.cred,
                    ptr::null(),
                    self.host_utf16.as_ptr(),
                    init_flags,
                    0,
                    0,
                    ptr::null(),
                    0,
                    &mut self.ctxt,
                    &mut out_desc,
                    &mut attrs,
                    ptr::null_mut(),
                )
            };
            self.has_ctxt = true;

            let out_token = if !outbufs[0].pvBuffer.is_null() && outbufs[0].cbBuffer > 0 {
                let data = unsafe {
                    slice::from_raw_parts(
                        outbufs[0].pvBuffer as *const u8,
                        outbufs[0].cbBuffer as usize,
                    )
                }
                .to_vec();
                unsafe { FreeContextBuffer(outbufs[0].pvBuffer) };
                Some(data)
            } else {
                if !outbufs[0].pvBuffer.is_null() {
                    unsafe { FreeContextBuffer(outbufs[0].pvBuffer) };
                }
                None
            };
            for buf in &outbufs[1..] {
                if !buf.pvBuffer.is_null() {
                    unsafe { FreeContextBuffer(buf.pvBuffer) };
                }
            }

            if status != SEC_I_CONTINUE_NEEDED && status != SEC_E_OK {
                return Err(BridgeError::TlsValidation(format!(
                    "Schannel 初始 ClientHello 失败 (0x{:08x})",
                    status as u32
                )));
            }
            if let Some(bytes) = out_token {
                self.stream.write_all(&bytes).map_err(BridgeError::Io)?;
                self.stream.flush().map_err(BridgeError::Io)?;
            }
            if status == SEC_E_OK {
                return self.finish_handshake();
            }
        }

        let mut need_read = self.enc_in.is_empty();
        loop {
            if need_read {
                let mut chunk = [0u8; 8192];
                let n = self.stream.read(&mut chunk).map_err(BridgeError::Io)?;
                if n == 0 {
                    return Err(BridgeError::TlsValidation(
                        "TLS 握手期间对端提前断开连接".to_string(),
                    ));
                }
                self.enc_in.extend_from_slice(&chunk[..n]);
            }

            let mut inbufs = unsafe {
                [
                    make_secbuf(SECBUFFER_TOKEN, Some(&mut self.enc_in)),
                    make_secbuf(SECBUFFER_EMPTY, None),
                ]
            };
            let in_desc = unsafe { make_secbuf_desc(&mut inbufs) };
            let mut outbufs = unsafe {
                [
                    make_secbuf(SECBUFFER_TOKEN, None),
                    make_secbuf(SECBUFFER_ALERT, None),
                    make_secbuf(SECBUFFER_EMPTY, None),
                ]
            };
            let mut out_desc = unsafe { make_secbuf_desc(&mut outbufs) };
            let mut attrs = 0u32;

            let status = unsafe {
                InitializeSecurityContextW(
                    &self.cred,
                    &self.ctxt,
                    self.host_utf16.as_ptr(),
                    init_flags,
                    0,
                    0,
                    &in_desc,
                    0,
                    ptr::null_mut(),
                    &mut out_desc,
                    &mut attrs,
                    ptr::null_mut(),
                )
            };

            let out_token = if !outbufs[0].pvBuffer.is_null() && outbufs[0].cbBuffer > 0 {
                let data = unsafe {
                    slice::from_raw_parts(
                        outbufs[0].pvBuffer as *const u8,
                        outbufs[0].cbBuffer as usize,
                    )
                }
                .to_vec();
                unsafe { FreeContextBuffer(outbufs[0].pvBuffer) };
                Some(data)
            } else {
                if !outbufs[0].pvBuffer.is_null() {
                    unsafe { FreeContextBuffer(outbufs[0].pvBuffer) };
                }
                None
            };
            for buf in &outbufs[1..] {
                if !buf.pvBuffer.is_null() {
                    unsafe { FreeContextBuffer(buf.pvBuffer) };
                }
            }

            match status {
                SEC_E_INCOMPLETE_MESSAGE => {
                    need_read = true;
                }
                SEC_I_CONTINUE_NEEDED => {
                    self.consume_extra(&inbufs[1]);
                    if let Some(bytes) = out_token {
                        self.stream.write_all(&bytes).map_err(BridgeError::Io)?;
                        self.stream.flush().map_err(BridgeError::Io)?;
                    }
                    need_read = self.enc_in.is_empty();
                }
                SEC_E_OK => {
                    self.consume_extra(&inbufs[1]);
                    if let Some(bytes) = out_token {
                        self.stream.write_all(&bytes).map_err(BridgeError::Io)?;
                        self.stream.flush().map_err(BridgeError::Io)?;
                    }
                    return self.finish_handshake();
                }
                err => {
                    return Err(BridgeError::TlsValidation(format!(
                        "Schannel 握手失败 (0x{:08x})",
                        err as u32
                    )));
                }
            }
        }
    }

    fn consume_extra(
        &mut self,
        extra: &windows_sys::Win32::Security::Authentication::Identity::SecBuffer,
    ) {
        use windows_sys::Win32::Security::Authentication::Identity::SECBUFFER_EXTRA;
        retain_extra_bytes(
            &mut self.enc_in,
            extra.BufferType == SECBUFFER_EXTRA,
            extra.cbBuffer as usize,
        );
    }

    fn finish_handshake(&mut self) -> Result<(), BridgeError> {
        use std::ffi::c_void;
        use std::ptr;
        use windows_sys::Win32::Foundation::SEC_E_OK;
        use windows_sys::Win32::Security::Authentication::Identity::{
            QueryContextAttributesW, SECPKG_ATTR_REMOTE_CERT_CONTEXT, SECPKG_ATTR_STREAM_SIZES,
        };
        use windows_sys::Win32::Security::Cryptography::{
            CertFreeCertificateContext, CERT_CONTEXT,
        };

        let mut cert_ctx: *const CERT_CONTEXT = ptr::null();
        let status = unsafe {
            QueryContextAttributesW(
                &self.ctxt,
                SECPKG_ATTR_REMOTE_CERT_CONTEXT,
                &mut cert_ctx as *mut _ as *mut c_void,
            )
        };
        if status != SEC_E_OK || cert_ctx.is_null() {
            return Err(BridgeError::TlsValidation(format!(
                "读取对端证书上下文失败 (0x{:08x})",
                status as u32
            )));
        }

        let verify_res = unsafe {
            let additional = (*cert_ctx).hCertStore;
            let res = verify_cert_context_offline(cert_ctx, additional, &self.host);
            CertFreeCertificateContext(cert_ctx);
            res
        };
        verify_res?;

        let sizes_status = unsafe {
            QueryContextAttributesW(
                &self.ctxt,
                SECPKG_ATTR_STREAM_SIZES,
                &mut self.sizes as *mut _ as *mut c_void,
            )
        };
        if sizes_status != SEC_E_OK {
            return Err(BridgeError::TlsValidation(format!(
                "读取 Schannel 流缓冲区尺寸失败 (0x{:08x})",
                sizes_status as u32
            )));
        }
        Ok(())
    }
}

#[cfg(windows)]
impl<S: Read + Write> Write for Win32SchannelStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        use windows_sys::Win32::Foundation::SEC_E_OK;
        use windows_sys::Win32::Security::Authentication::Identity::{
            EncryptMessage, SECBUFFER_DATA, SECBUFFER_EMPTY, SECBUFFER_STREAM_HEADER,
            SECBUFFER_STREAM_TRAILER,
        };

        if buf.is_empty() {
            return Ok(0);
        }
        let max_msg = (self.sizes.cbMaximumMessage as usize).max(1);
        let len = buf.len().min(max_msg);
        let header_len = self.sizes.cbHeader as usize;
        let trailer_len = self.sizes.cbTrailer as usize;
        let mut out = vec![0u8; header_len + len + trailer_len];
        out[header_len..header_len + len].copy_from_slice(&buf[..len]);

        let total = unsafe {
            let (head, rest) = out.split_at_mut(header_len);
            let (data, tail) = rest.split_at_mut(len);
            let mut bufs = [
                make_secbuf(SECBUFFER_STREAM_HEADER, Some(head)),
                make_secbuf(SECBUFFER_DATA, Some(data)),
                make_secbuf(SECBUFFER_STREAM_TRAILER, Some(tail)),
                make_secbuf(SECBUFFER_EMPTY, None),
            ];
            let desc = make_secbuf_desc(&mut bufs);
            let status = EncryptMessage(&self.ctxt, 0, &desc, 0);
            if status != SEC_E_OK {
                return Err(io::Error::from_raw_os_error(status));
            }
            (bufs[0].cbBuffer + bufs[1].cbBuffer + bufs[2].cbBuffer) as usize
        };

        self.stream.write_all(&out[..total])?;
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(windows)]
impl<S: Read + Write> Read for Win32SchannelStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use std::ptr;
        use windows_sys::Win32::Foundation::{
            SEC_E_INCOMPLETE_MESSAGE, SEC_E_OK, SEC_I_CONTEXT_EXPIRED, SEC_I_RENEGOTIATE,
        };
        use windows_sys::Win32::Security::Authentication::Identity::{
            DecryptMessage, SECBUFFER_DATA, SECBUFFER_EMPTY, SECBUFFER_EXTRA,
        };

        if buf.is_empty() {
            return Ok(0);
        }

        loop {
            if self.dec_pos < self.dec_in.len() {
                let avail = &self.dec_in[self.dec_pos..];
                let n = buf.len().min(avail.len());
                buf[..n].copy_from_slice(&avail[..n]);
                self.dec_pos += n;
                if self.dec_pos >= self.dec_in.len() {
                    self.dec_in.clear();
                    self.dec_pos = 0;
                }
                return Ok(n);
            }
            if self.eof {
                return Ok(0);
            }

            if self.enc_in.is_empty() {
                let mut chunk = [0u8; 8192];
                let n = self.stream.read(&mut chunk)?;
                if n == 0 {
                    self.eof = true;
                    return Ok(0);
                }
                self.enc_in.extend_from_slice(&chunk[..n]);
            }

            let base_ptr = self.enc_in.as_ptr() as usize;
            let mut bufs = unsafe {
                [
                    make_secbuf(SECBUFFER_DATA, Some(&mut self.enc_in)),
                    make_secbuf(SECBUFFER_EMPTY, None),
                    make_secbuf(SECBUFFER_EMPTY, None),
                    make_secbuf(SECBUFFER_EMPTY, None),
                ]
            };
            let desc = unsafe { make_secbuf_desc(&mut bufs) };
            let status = unsafe { DecryptMessage(&self.ctxt, &desc, 0, ptr::null_mut()) };

            match status {
                SEC_E_OK => {
                    let start = bufs[1].pvBuffer as usize - base_ptr;
                    let end = start + bufs[1].cbBuffer as usize;
                    self.dec_in.clear();
                    self.dec_in.extend_from_slice(&self.enc_in[start..end]);
                    self.dec_pos = 0;
                    retain_extra_bytes(
                        &mut self.enc_in,
                        bufs[3].BufferType == SECBUFFER_EXTRA,
                        bufs[3].cbBuffer as usize,
                    );
                }
                SEC_E_INCOMPLETE_MESSAGE => {
                    let mut chunk = [0u8; 8192];
                    let n = self.stream.read(&mut chunk)?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "TLS 流在完整密文帧前提前 EOF",
                        ));
                    }
                    self.enc_in.extend_from_slice(&chunk[..n]);
                }
                SEC_I_CONTEXT_EXPIRED => {
                    self.eof = true;
                    return Ok(0);
                }
                SEC_I_RENEGOTIATE => {
                    retain_extra_bytes(
                        &mut self.enc_in,
                        bufs[3].BufferType == SECBUFFER_EXTRA,
                        bufs[3].cbBuffer as usize,
                    );
                    self.perform_handshake(false)
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
                }
                err => return Err(io::Error::from_raw_os_error(err)),
            }
        }
    }
}

#[cfg(windows)]
unsafe fn verify_cert_context_offline(
    cert: *const windows_sys::Win32::Security::Cryptography::CERT_CONTEXT,
    additional_store: windows_sys::Win32::Security::Cryptography::HCERTSTORE,
    host: &str,
) -> Result<(), BridgeError> {
    use std::ffi::c_void;
    use std::ptr;
    use windows_sys::Win32::Security::Cryptography::{
        CertFreeCertificateChain, CertGetCertificateChain, CertVerifyCertificateChainPolicy,
        CERT_CHAIN_CONTEXT, CERT_CHAIN_PARA, CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS,
        CERT_CHAIN_POLICY_PARA, CERT_CHAIN_POLICY_SSL, CERT_CHAIN_POLICY_STATUS,
    };

    #[repr(C)]
    struct SslExtraCertChainPolicyPara {
        cb_size: u32,
        dw_auth_type: u32,
        fdw_checks: u32,
        pwsz_server_name: *mut u16,
    }

    const AUTHTYPE_SERVER: u32 = 0x02;

    if cert.is_null() {
        return Err(BridgeError::TlsValidation("对端证书上下文为空".to_string()));
    }
    if host.trim().is_empty() {
        return Err(BridgeError::TlsValidation("SNI 主机名为空".to_string()));
    }

    let mut host_utf16: Vec<u16> = host.encode_utf16().collect();
    host_utf16.push(0);

    let mut para = CERT_CHAIN_PARA::default();
    para.cbSize = std::mem::size_of::<CERT_CHAIN_PARA>() as u32;

    let flags = offline_chain_flags();
    let mut chain: *mut CERT_CHAIN_CONTEXT = ptr::null_mut();
    let built = CertGetCertificateChain(
        ptr::null_mut(),
        cert,
        ptr::null(),
        additional_store,
        &para,
        flags,
        ptr::null(),
        &mut chain,
    );
    let mut result = Ok(());
    if built == 0 || chain.is_null() {
        result = Err(BridgeError::TlsValidation(
            "离线证书链构建失败（禁止 AIA/CRL 带外抓取）".to_string(),
        ));
    } else {
        let mut extra = SslExtraCertChainPolicyPara {
            cb_size: std::mem::size_of::<SslExtraCertChainPolicyPara>() as u32,
            dw_auth_type: AUTHTYPE_SERVER,
            fdw_checks: 0,
            pwsz_server_name: host_utf16.as_mut_ptr(),
        };
        let mut policy = CERT_CHAIN_POLICY_PARA::default();
        policy.cbSize = std::mem::size_of::<CERT_CHAIN_POLICY_PARA>() as u32;
        policy.dwFlags = CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS;
        policy.pvExtraPolicyPara = &mut extra as *mut _ as *mut c_void;
        let mut status = CERT_CHAIN_POLICY_STATUS::default();
        status.cbSize = std::mem::size_of::<CERT_CHAIN_POLICY_STATUS>() as u32;

        let verified =
            CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &policy, &mut status);
        if verified == 0 {
            result = Err(BridgeError::TlsValidation(
                "CertVerifyCertificateChainPolicy 调用失败".to_string(),
            ));
        } else if status.dwError != 0 {
            result = Err(BridgeError::TlsValidation(format!(
                "证书链策略校验失败（dwError=0x{:08x}，主机名/链/有效期不通过）",
                status.dwError
            )));
        }
    }

    if !chain.is_null() {
        CertFreeCertificateChain(chain);
    }
    result
}

#[cfg(windows)]
#[allow(dead_code)]
pub fn verify_offline_chain(der: &[u8], host: &str) -> Result<(), BridgeError> {
    use std::ptr;
    use windows_sys::Win32::Security::Cryptography::{
        CertCreateCertificateContext, CertFreeCertificateContext, PKCS_7_ASN_ENCODING,
        X509_ASN_ENCODING,
    };

    if der.is_empty() {
        return Err(BridgeError::TlsValidation("证书 DER 为空".to_string()));
    }
    if host.trim().is_empty() {
        return Err(BridgeError::TlsValidation("SNI 主机名为空".to_string()));
    }

    unsafe {
        let cert = CertCreateCertificateContext(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            der.as_ptr(),
            der.len() as u32,
        );
        if cert.is_null() {
            return Err(BridgeError::TlsValidation(
                "CertCreateCertificateContext 失败（证书格式非法）".to_string(),
            ));
        }
        let res = verify_cert_context_offline(cert, ptr::null_mut(), host);
        CertFreeCertificateContext(cert);
        res
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    #[test]
    fn garbage_certificate_fails_closed() {
        let err = verify_offline_chain(b"not a certificate", "imap.example.com").unwrap_err();
        assert!(matches!(err, BridgeError::TlsValidation(_)));
    }

    #[test]
    fn offline_chain_flags_forbid_network_fetch_and_root_autoupdate() {
        use windows_sys::Win32::Security::Authentication::Identity::{
            ISC_REQ_MANUAL_CRED_VALIDATION, SCH_CRED_MANUAL_CRED_VALIDATION,
        };
        use windows_sys::Win32::Security::Cryptography::{
            CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE,
            CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY,
        };
        let flags = offline_chain_flags();
        assert_ne!(flags & CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, 0);
        assert_ne!(flags & CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY, 0);
        assert_ne!(flags & CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE, 0);
        assert_ne!(schannel_cred_flags() & SCH_CRED_MANUAL_CRED_VALIDATION, 0);
        assert_ne!(schannel_init_flags() & ISC_REQ_MANUAL_CRED_VALIDATION, 0);
    }

    #[test]
    fn secbuffer_extra_is_preserved_across_coalesced_records() {
        let mut buffer = b"record-one-record-two".to_vec();
        retain_extra_bytes(&mut buffer, true, b"record-two".len());
        assert_eq!(buffer, b"record-two");

        let mut partial = b"partial".to_vec();
        let partial_len = partial.len();
        retain_extra_bytes(&mut partial, true, partial_len);
        assert_eq!(partial, b"partial");

        let mut consumed = b"all-consumed".to_vec();
        retain_extra_bytes(&mut consumed, false, 0);
        assert!(consumed.is_empty());
    }

    #[test]
    fn direct_schannel_handshake_fails_closed_on_invalid_server_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(b"NOT A VALID TLS SERVER HELLO");
            }
        });
        let tcp = std::net::TcpStream::connect(addr).unwrap();
        let err = wrap_tls(tcp, "imap.example.com").unwrap_err();
        assert!(matches!(err, BridgeError::TlsValidation(_)));
        let _ = handle.join();
    }
}
