//! TLS 通道：`native_tls`（Windows 走 Schannel）+ Windows 离线证书链复核。
//!
//! AIA / CRL / OCSP 一律禁止绕过 SOCKS5 代理进行带外抓取：
//! * `CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL`
//! * `CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY`
//! * `CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE`
//!
//! 任一步失败即 fail closed，绝不降级为明文或跳过主机名校验。

use std::io::{Read, Write};

use crate::BridgeError;

pub fn wrap_tls<S: Read + Write + std::fmt::Debug + 'static>(
    stream: S,
    host: &str,
) -> Result<native_tls::TlsStream<S>, BridgeError> {
    let connector = native_tls::TlsConnector::builder()
        .build()
        .map_err(BridgeError::Tls)?;
    let tls = connector
        .connect(host, stream)
        .map_err(|err| BridgeError::TlsValidation(format!("TLS 握手/证书校验失败: {err}")))?;

    #[cfg(windows)]
    {
        let peer = tls
            .peer_certificate()
            .map_err(|err| BridgeError::TlsValidation(format!("读取对端证书失败: {err}")))?
            .ok_or_else(|| BridgeError::TlsValidation("TLS 对端未提供证书".to_string()))?;
        let der = peer
            .to_der()
            .map_err(|err| BridgeError::TlsValidation(format!("导出对端证书 DER 失败: {err}")))?;
        verify_offline_chain(&der, host)?;
    }

    Ok(tls)
}

#[cfg(windows)]
pub fn verify_offline_chain(der: &[u8], host: &str) -> Result<(), BridgeError> {
    use std::ffi::c_void;
    use std::ptr;
    use windows_sys::Win32::Security::Cryptography::{
        CertCreateCertificateContext, CertFreeCertificateChain, CertFreeCertificateContext,
        CertGetCertificateChain, CertVerifyCertificateChainPolicy,
        CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, CERT_CHAIN_CONTEXT,
        CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE, CERT_CHAIN_PARA,
        CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS, CERT_CHAIN_POLICY_PARA,
        CERT_CHAIN_POLICY_SSL, CERT_CHAIN_POLICY_STATUS, CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY,
        PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };

    #[repr(C)]
    struct SslExtraCertChainPolicyPara {
        cb_size: u32,
        dw_auth_type: u32,
        fdw_checks: u32,
        pwsz_server_name: *mut u16,
    }

    const AUTHTYPE_SERVER: u32 = 0x02;

    if der.is_empty() {
        return Err(BridgeError::TlsValidation("证书 DER 为空".to_string()));
    }
    if host.trim().is_empty() {
        return Err(BridgeError::TlsValidation("SNI 主机名为空".to_string()));
    }

    let mut host_utf16: Vec<u16> = host.encode_utf16().collect();
    host_utf16.push(0);

    let mut result = Ok(());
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

        let mut para = CERT_CHAIN_PARA::default();
        para.cbSize = std::mem::size_of::<CERT_CHAIN_PARA>() as u32;

        let flags = CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL
            | CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY
            | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE;

        let mut chain: *mut CERT_CHAIN_CONTEXT = ptr::null_mut();
        let built = CertGetCertificateChain(
            ptr::null_mut(),
            cert,
            ptr::null(),
            ptr::null_mut(),
            &para,
            flags,
            ptr::null(),
            &mut chain,
        );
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

            let verified = CertVerifyCertificateChainPolicy(
                CERT_CHAIN_POLICY_SSL,
                chain,
                &policy,
                &mut status,
            );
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
        CertFreeCertificateContext(cert);
    }
    result
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn garbage_certificate_fails_closed() {
        let err = verify_offline_chain(b"not a certificate", "imap.example.com").unwrap_err();
        assert!(matches!(err, BridgeError::TlsValidation(_)));
    }
}
