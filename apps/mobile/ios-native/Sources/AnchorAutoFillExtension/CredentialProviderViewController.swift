import AuthenticationServices
import Foundation
import LocalAuthentication
import UIKit
import AnchorMobileCore

/// `< 10 MB` AutoFill Credential Provider extension shell.
///
/// Strictly zero password-hashing KDF calls, zero local database access, zero
/// network APIs. The extension unseals only the 32-byte `autofill_index_key`
/// from the device-only Keychain, queries the shared C-ABI v2 kernel for masked
/// candidates, and re-queries the selected single entry only after explicit
/// biometric authentication succeeds.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private struct Candidate {
        let entityId: String
        let domain: String
        let displayName: String
    }

    private struct SelectedCredential {
        let username: String
        let passwordBytes: Data
    }

    private var candidates: [Candidate] = []
    private var activeDomain: String?
    private var authContext: LAContext?
    private var isCompleting = false

    // MARK: - ASCredentialProviderViewController

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        candidates = []
        activeDomain = nil
        isCompleting = false

        let domains = extractDomains(from: serviceIdentifiers)
        guard let primaryDomain = domains.first else {
            cancelRequest(code: .credentialIdentityNotFound)
            return
        }
        activeDomain = primaryDomain

        do {
            let matches = try loadCandidates(for: domains)
            guard !matches.isEmpty else {
                cancelRequest(code: .credentialIdentityNotFound)
                return
            }
            candidates = matches
            presentMaskedCandidates(matches)
        } catch {
            cancelRequest(code: .failed)
        }
    }

    // MARK: - Domain extraction

    private func extractDomains(from identifiers: [ASCredentialServiceIdentifier]) -> [String] {
        var seen = Set<String>()
        var domains: [String] = []
        for identifier in identifiers {
            let rawDomain: String
            switch identifier.type {
            case .domain:
                rawDomain = identifier.identifier
            case .URL:
                guard let host = URLComponents(string: identifier.identifier)?.host else { continue }
                rawDomain = host
            @unknown default:
                continue
            }
            let normalized = rawDomain
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            guard !normalized.isEmpty, normalized.count <= 512, !seen.contains(normalized) else {
                continue
            }
            seen.insert(normalized)
            domains.append(normalized)
        }
        return domains
    }

    // MARK: - Candidate loading (masked metadata only)

    private func loadCandidates(for domains: [String]) throws -> [Candidate] {
        let vaultId = try AnchorKeychainVault.readVaultId()
        var key = try AnchorKeychainVault.loadAutofillIndexKey()
        defer { wipe(&key) }
        let blob = try AnchorKeychainVault.readAutofillIndex()

        var merged: [Candidate] = []
        var seen = Set<String>()
        for domain in domains {
            var json = try AnchorNativeCrypto.queryDomainJson(
                blob: blob,
                vaultId: vaultId,
                key: key,
                queryDomain: domain
            )
            defer { wipe(&json) }
            for candidate in try parseMaskedCandidates(from: json) where !seen.contains(candidate.entityId) {
                seen.insert(candidate.entityId)
                merged.append(candidate)
            }
        }
        return merged
    }

    private func parseMaskedCandidates(from json: Data) throws -> [Candidate] {
        let object = try JSONSerialization.jsonObject(with: json, options: [])
        guard let entries = object as? [[String: Any]] else {
            return []
        }
        var parsed: [Candidate] = []
        for entry in entries {
            guard let entityId = (entry["entity_id"] as? String)?
                .trimmingCharacters(in: .whitespacesAndNewlines),
                !entityId.isEmpty
            else {
                continue
            }
            let domain = (entry["domain"] as? String) ?? ""
            let title = (entry["title"] as? String)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let displayBase = title.isEmpty ? domain : title
            let maskedUser = maskUsername((entry["username"] as? String) ?? "")
            let displayName = maskedUser.isEmpty ? displayBase : "\(displayBase) · \(maskedUser)"
            parsed.append(Candidate(entityId: entityId, domain: domain, displayName: displayName))
        }
        return parsed
    }

    private func maskUsername(_ username: String) -> String {
        guard !username.isEmpty else { return "" }
        guard username.count > 2 else { return "••" }
        let first = username.prefix(1)
        let last = username.suffix(1)
        return "\(first)•••\(last)"
    }

    // MARK: - Masked candidate UI

    private func presentMaskedCandidates(_ matches: [Candidate]) {
        let alert = UIAlertController(
            title: "Anchor Vault",
            message: "选择要填充的脱敏候选，随后需通过生物识别确认。",
            preferredStyle: .alert
        )
        for candidate in matches {
            let label = "\(candidate.displayName) · \(candidate.domain)"
            alert.addAction(UIAlertAction(title: label, style: .default) { [weak self] _ in
                self?.authorizeAndComplete(candidate)
            })
        }
        alert.addAction(UIAlertAction(title: "取消", style: .cancel) { [weak self] _ in
            self?.cancelRequest(code: .userCanceled)
        })
        present(alert, animated: true)
    }

    // MARK: - Biometric authorization and single-credential completion

    private func authorizeAndComplete(_ candidate: Candidate) {
        guard !isCompleting else { return }
        isCompleting = true
        let context = LAContext()
        context.localizedCancelTitle = "取消"
        authContext = context
        context.evaluatePolicy(
            .deviceOwnerAuthenticationWithBiometrics,
            localizedReason: "使用 Face ID 或 Touch ID 确认填充 \(candidate.domain)"
        ) { [weak self] success, _ in
            DispatchQueue.main.async {
                guard let self else { return }
                self.authContext?.invalidate()
                self.authContext = nil
                if success {
                    self.completeWithSelectedCredential(candidate)
                } else {
                    self.isCompleting = false
                    self.cancelRequest(code: .userCanceled)
                }
            }
        }
    }

    private func completeWithSelectedCredential(_ candidate: Candidate) {
        do {
            let domain = candidate.domain.isEmpty ? (activeDomain ?? "") : candidate.domain
            guard !domain.isEmpty else {
                isCompleting = false
                cancelRequest(code: .credentialIdentityNotFound)
                return
            }
            let vaultId = try AnchorKeychainVault.readVaultId()
            var key = try AnchorKeychainVault.loadAutofillIndexKey()
            defer { wipe(&key) }
            let blob = try AnchorKeychainVault.readAutofillIndex()

            var json = try AnchorNativeCrypto.queryDomainJson(
                blob: blob,
                vaultId: vaultId,
                key: key,
                queryDomain: domain
            )
            defer { wipe(&json) }
            guard let selected = try extractSelectedCredential(from: json, entityId: candidate.entityId) else {
                isCompleting = false
                cancelRequest(code: .credentialIdentityNotFound)
                return
            }

            var passwordBytes = selected.passwordBytes
            defer { wipe(&passwordBytes) }
            let password = String(decoding: passwordBytes, as: UTF8.self)
            let credential = ASPasswordCredential(user: selected.username, password: password)
            // Wipe our own buffers immediately; the system credential object is
            // the only remaining holder handed back to AuthenticationServices.
            wipe(&passwordBytes)
            wipe(&json)
            wipe(&key)

            extensionContext.completeRequest(withSelectedCredential: credential) { [weak self] _ in
                self?.isCompleting = false
            }
        } catch {
            isCompleting = false
            cancelRequest(code: .failed)
        }
    }

    private func extractSelectedCredential(from json: Data, entityId: String) throws -> SelectedCredential? {
        let object = try JSONSerialization.jsonObject(with: json, options: [])
        guard let entries = object as? [[String: Any]] else {
            return nil
        }
        for entry in entries {
            guard (entry["entity_id"] as? String) == entityId,
                  let username = entry["username"] as? String,
                  let password = entry["password"] as? String,
                  !password.isEmpty
            else {
                continue
            }
            return SelectedCredential(username: username, passwordBytes: Data(password.utf8))
        }
        return nil
    }

    // MARK: - Helpers

    private func cancelRequest(code: ASExtensionError.Code) {
        let error = NSError(domain: ASExtensionErrorDomain, code: code.rawValue, userInfo: nil)
        extensionContext.cancelRequest(withError: error)
    }

    private func wipe(_ data: inout Data) {
        guard !data.isEmpty else { return }
        data.resetBytes(in: data.startIndex..<data.endIndex)
    }
}
