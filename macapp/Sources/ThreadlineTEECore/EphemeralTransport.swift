// EphemeralTransport.swift — Hardened non-caching ephemeral URLSession factory
// and TLS SubjectPublicKeyInfo (SPKI) SHA-256 pinning delegate.
//
// Guarantees:
//   - Ephemeral configuration: urlCache = nil, httpCookieStorage = nil,
//     httpShouldSetCookies = false, urlCredentialStorage = nil
//   - Direct connection: connectionProxyDictionary = [:] (ignores system proxies)
//   - TLS 1.2+ minimum protocol version
//   - Refuses ALL HTTP redirects (completionHandler(nil))
//   - Optional TLS SPKI SHA-256 pinning that evaluates system trust AND verifies
//     the leaf certificate's SPKI SHA-256 against pinned 32-byte digests.
import CryptoKit
import Foundation
import Security

/// Delegate that refuses all HTTP redirects and optionally enforces TLS SPKI SHA-256 pinning.
public final class TLSSPKIPinningDelegate: NSObject, URLSessionDelegate, URLSessionTaskDelegate, @unchecked Sendable {
    /// Allowed 32-byte SHA-256 digests of the server leaf certificate's SubjectPublicKeyInfo (DER).
    /// When nil, standard system TLS trust is used without SPKI pinning.
    public let pinnedSPKISHA256s: Set<Data>?
    /// Optional host allowlist for pinning (if nil, pins apply to all TLS challenges on this session).
    public let pinnedHost: String?
    /// Last verified leaf SPKI SHA-256 observed on this delegate (for binding into `eat_nonce`).
    private let lock = NSLock()
    private var _observedSPKISHA256: Data?
    private var _observedSPKISHA256s: Set<Data> = []
    private var _dynamicPinnedSPKISHA256s: Set<Data>?

    public var observedSPKISHA256: Data? {
        lock.lock()
        defer { lock.unlock() }
        return _observedSPKISHA256
    }

    /// Lock-protected set of EVERY leaf SPKI SHA-256 observed on this session so far.
    public var observedSPKISHA256s: Set<Data> {
        lock.lock()
        defer { lock.unlock() }
        return _observedSPKISHA256s
    }

    /// Installs a dynamic post-attestation TLS SPKI pin so any subsequent TLS handshake on
    /// this session fails closed inside the delegate if the server presents a different leaf key.
    public func installDynamicPin(_ spkiSHA256: Data) {
        lock.lock()
        defer { lock.unlock() }
        _dynamicPinnedSPKISHA256s = [spkiSHA256]
    }

    public init(pinnedSPKISHA256s: Set<Data>? = nil, pinnedHost: String? = nil) {
        self.pinnedSPKISHA256s = pinnedSPKISHA256s
        self.pinnedHost = pinnedHost
    }

    // MARK: - Refuse all HTTP redirects

    public func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }

    // MARK: - TLS Server Trust + SPKI Pinning

    public func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let serverTrust = challenge.protectionSpace.serverTrust else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        lock.lock()
        let dynamicPins = _dynamicPinnedSPKISHA256s
        lock.unlock()
        let effectivePins = pinnedSPKISHA256s ?? dynamicPins

        // Always enforce system X.509 trust evaluation and record every observed leaf SPKI SHA-256
        // even when static `pinnedSPKISHA256s` is nil so TLS channel binding (`requireTLSSPKIBinding`)
        // can verify the attested SPKI against the actual TLS leaf presented on this connection.
        if let pins = effectivePins {
            // Fail closed on empty pin set.
            guard !pins.isEmpty else {
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }

            if let pinnedHost, challenge.protectionSpace.host.caseInsensitiveCompare(pinnedHost) != .orderedSame {
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
        }

        var cfError: CFError?
        guard SecTrustEvaluateWithError(serverTrust, &cfError) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        let leafSPKIHash = Self.leafSPKISHA256(from: serverTrust)
        if let pins = effectivePins {
            guard let leafSPKIHash else {
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
            // Constant-time match against any configured or dynamically installed pin.
            let matched = pins.contains { TEEProtocolConstants.constantTimeEqual($0, leafSPKIHash) }
            guard matched else {
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
        }

        if let leafSPKIHash {
            lock.lock()
            _observedSPKISHA256 = leafSPKIHash
            _observedSPKISHA256s.insert(leafSPKIHash)
            lock.unlock()
        }
        completionHandler(.useCredential, URLCredential(trust: serverTrust))
    }

    // MARK: - SPKI DER & SHA-256 Helpers

    /// Evaluates whether a given public key's SPKI SHA-256 matches the configured pin set.
    /// Useful for both TLS challenge verification and deterministic unit tests.
    public func matchesPin(publicKey: SecKey) -> Bool {
        guard let pins = pinnedSPKISHA256s, !pins.isEmpty,
              let hash = Self.spkiSHA256(for: publicKey) else {
            return false
        }
        return pins.contains { TEEProtocolConstants.constantTimeEqual($0, hash) }
    }

    public static func leafSPKISHA256(from trust: SecTrust) -> Data? {
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let leaf = chain.first,
              let publicKey = SecCertificateCopyKey(leaf) else {
            return nil
        }
        return spkiSHA256(for: publicKey)
    }

    /// Computes SHA-256 of the RFC 5280 SubjectPublicKeyInfo (DER) for an RSA or EC public key.
    public static func spkiSHA256(for publicKey: SecKey) -> Data? {
        guard let spkiDER = spkiDER(for: publicKey) else { return nil }
        return TEEProtocolConstants.sha256Data(spkiDER)
    }

    /// Wraps `SecKeyCopyExternalRepresentation` in the standard RFC 5280 SubjectPublicKeyInfo
    /// ASN.1 DER envelope for RSA (any key size) and EC (P-256 / P-384).
    public static func spkiDER(for publicKey: SecKey) -> Data? {
        guard let attrs = SecKeyCopyAttributes(publicKey) as? [CFString: Any],
              let keyType = attrs[kSecAttrKeyType] as? String,
              let rawKey = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else {
            return nil
        }

        let algID: [UInt8]
        if keyType == (kSecAttrKeyTypeRSA as String) {
            // SEQUENCE { OID rsaEncryption (1.2.840.113549.1.1.1), NULL }
            algID = [
                0x30, 0x0D,
                0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01,
                0x05, 0x00,
            ]
        } else if keyType == (kSecAttrKeyTypeECSECPrimeRandom as String) {
            let bits = attrs[kSecAttrKeySizeInBits] as? Int ?? 0
            if bits == 256 {
                // SEQUENCE { OID id-ecPublicKey (1.2.840.10045.2.1), OID prime256v1 (1.2.840.10045.3.1.7) }
                algID = [
                    0x30, 0x13,
                    0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
                    0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
                ]
            } else if bits == 384 {
                // SEQUENCE { OID id-ecPublicKey, OID secp384r1 (1.3.132.0.34) }
                algID = [
                    0x30, 0x10,
                    0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
                    0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22,
                ]
            } else {
                return nil
            }
        } else {
            return nil
        }

        // BIT STRING: 0x03 <len> 0x00 <rawKey>
        var bitStringPayload = Data([0x00])
        bitStringPayload.append(rawKey)
        let bitString = derTLV(tag: 0x03, value: bitStringPayload)

        var seqPayload = Data(algID)
        seqPayload.append(bitString)
        return derTLV(tag: 0x30, value: seqPayload)
    }

    private static func derTLV(tag: UInt8, value: Data) -> Data {
        var out = Data([tag])
        let len = value.count
        if len < 0x80 {
            out.append(UInt8(len))
        } else if len < 0x100 {
            out.append(0x81)
            out.append(UInt8(len))
        } else if len < 0x10000 {
            out.append(0x82)
            out.append(UInt8((len >> 8) & 0xFF))
            out.append(UInt8(len & 0xFF))
        } else {
            out.append(0x83)
            out.append(UInt8((len >> 16) & 0xFF))
            out.append(UInt8((len >> 8) & 0xFF))
            out.append(UInt8(len & 0xFF))
        }
        out.append(value)
        return out
    }
}

/// Factory for hardened ephemeral `URLSession` instances used across ThreadlineTEECore.
public enum EphemeralTransport {
    /// Builds a hardened ephemeral `URLSessionConfiguration` with zero disk/memory caching,
    /// no cookies, no credential storage, no system proxies, and TLS 1.2+ minimum.
    public static func makeConfiguration(
        timeoutForRequest: TimeInterval = 30,
        timeoutForResource: TimeInterval = 60,
        httpMaximumConnectionsPerHost: Int? = nil,
        protocolClasses: [AnyClass]? = nil
    ) -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.urlCredentialStorage = nil
        config.connectionProxyDictionary = [:]
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = timeoutForRequest
        config.timeoutIntervalForResource = timeoutForResource
        if let maxConns = httpMaximumConnectionsPerHost {
            config.httpMaximumConnectionsPerHost = maxConns
        }
        if let protocolClasses {
            config.protocolClasses = protocolClasses
        }
        return config
    }

    /// Creates a hardened ephemeral `URLSession` along with its `TLSSPKIPinningDelegate`
    /// so callers can inspect `delegate.observedSPKISHA256s` and install dynamic pins for TLS channel binding.
    public static func makeSessionWithDelegate(
        pinnedSPKISHA256s: Set<Data>? = nil,
        pinnedHost: String? = nil,
        timeoutForRequest: TimeInterval = 30,
        timeoutForResource: TimeInterval = 60,
        httpMaximumConnectionsPerHost: Int? = nil,
        protocolClasses: [AnyClass]? = nil
    ) -> (session: URLSession, delegate: TLSSPKIPinningDelegate) {
        let config = makeConfiguration(
            timeoutForRequest: timeoutForRequest,
            timeoutForResource: timeoutForResource,
            httpMaximumConnectionsPerHost: httpMaximumConnectionsPerHost,
            protocolClasses: protocolClasses
        )
        let delegate = TLSSPKIPinningDelegate(
            pinnedSPKISHA256s: pinnedSPKISHA256s,
            pinnedHost: pinnedHost
        )
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        return (session, delegate)
    }

    /// Creates a hardened ephemeral `URLSession` that refuses redirects and optionally pins TLS SPKI.
    public static func makeSession(
        pinnedSPKISHA256s: Set<Data>? = nil,
        pinnedHost: String? = nil,
        timeoutForRequest: TimeInterval = 30,
        timeoutForResource: TimeInterval = 60,
        protocolClasses: [AnyClass]? = nil
    ) -> URLSession {
        makeSessionWithDelegate(
            pinnedSPKISHA256s: pinnedSPKISHA256s,
            pinnedHost: pinnedHost,
            timeoutForRequest: timeoutForRequest,
            timeoutForResource: timeoutForResource,
            protocolClasses: protocolClasses
        ).session
    }
}
