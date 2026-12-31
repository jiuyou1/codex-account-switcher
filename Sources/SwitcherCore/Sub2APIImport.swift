import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// One OpenAI OAuth account decoded from a Sub2API `sub2api-accounts.json` export.
public struct Sub2APIImportAccount: Sendable, Equatable {
    public let name: String?
    public let platform: String?
    public let type: String?
    public let accessToken: String?
    public let refreshToken: String?
    public let idToken: String?
    public let accountID: String?
    public let clientID: String?

    public init(
        name: String?,
        platform: String?,
        type: String?,
        accessToken: String?,
        refreshToken: String?,
        idToken: String?,
        accountID: String?,
        clientID: String?
    ) {
        self.name = name
        self.platform = platform
        self.type = type
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.idToken = idToken
        self.accountID = accountID
        self.clientID = clientID
    }

    public var email: String? { name?.trimmedFast() }

    public var isOpenAIOAuth: Bool {
        let platformValue = (platform ?? "").trimmedFast()
        let typeValue = (type ?? "").trimmedFast()
        let platformMatches = platformValue.isEmpty || platformValue.equalsIgnoringCase("openai")
        let typeMatches = typeValue.isEmpty || typeValue.equalsIgnoringCase("oauth")
        return platformMatches && typeMatches
    }
}

/// OAuth token response returned by `https://auth.openai.com/oauth/token`.
public struct Sub2APIOAuthTokens: Decodable, Sendable {
    public let id_token: String?
    public let access_token: String?
    public let refresh_token: String?
    public let expires_in: Int?

    public init(id_token: String?, access_token: String?, refresh_token: String?, expires_in: Int?) {
        self.id_token = id_token
        self.access_token = access_token
        self.refresh_token = refresh_token
        self.expires_in = expires_in
    }
}

public enum Sub2APIImportError: LocalizedError, Equatable, Sendable {
    case invalidJSON
    case noAccounts
    case missingRefreshToken
    case missingIDToken
    case missingAccessToken
    case missingAccountID
    case accountMismatch
    case refreshFailed

    public var errorDescription: String? {
        switch self {
        case .invalidJSON:
            "The file is not a valid Sub2API accounts JSON export."
        case .noAccounts:
            "No accounts were found in the Sub2API export."
        case .missingRefreshToken:
            "The Sub2API account has no refresh_token."
        case .missingIDToken:
            "OpenAI did not return an id_token while renewing the Sub2API refresh_token."
        case .missingAccessToken:
            "The Sub2API account has no access_token."
        case .missingAccountID:
            "The OpenAI account id could not be determined from the Sub2API export."
        case .accountMismatch:
            "The Sub2API account id does not match the id_token account."
        case .refreshFailed:
            "OpenAI rejected the Sub2API refresh_token (it may be revoked or already rotated)."
        }
    }
}

public enum Sub2APIImport {
    /// Default Codex OAuth client id. Overridden by `credentials.client_id` when present.
    public static let defaultClientID = "app_EMoamEEZ73f0CkXaXp7hrann"
    public static let oauthTokenEndpoint = URL(string: "https://auth.openai.com/oauth/token")!

    public typealias TokenExchanger = @Sendable (_ refreshToken: String, _ clientID: String) async throws -> Sub2APIOAuthTokens

    /// Parses a Sub2API export. Accepts the normal `{ "accounts": [...] }` envelope,
    /// a bare array of accounts, or a single account object that has `credentials`.
    public static func parse(_ data: Data) throws -> [Sub2APIImportAccount] {
        guard data.count <= 32 * 1024 * 1024 else { throw Sub2APIImportError.invalidJSON }
        let root: Any
        do {
            root = try JSONSerialization.jsonObject(with: data, options: [])
        } catch {
            throw Sub2APIImportError.invalidJSON
        }

        var rawAccounts: [[String: Any]] = []
        if let array = root as? [Any] {
            rawAccounts = array.compactMap { $0 as? [String: Any] }
        } else if let dictionary = root as? [String: Any] {
            if let accounts = dictionary["accounts"] as? [Any] {
                rawAccounts = accounts.compactMap { $0 as? [String: Any] }
            } else if dictionary["credentials"] is [String: Any] {
                rawAccounts = [dictionary]
            } else {
                throw Sub2APIImportError.invalidJSON
            }
        } else {
            throw Sub2APIImportError.invalidJSON
        }

        guard !rawAccounts.isEmpty else { throw Sub2APIImportError.noAccounts }

        return rawAccounts.map { raw in
            let credentials = raw["credentials"] as? [String: Any] ?? [:]
            return Sub2APIImportAccount(
                name: stringValue(raw["name"]) ?? stringValue(raw["email"]),
                platform: stringValue(raw["platform"]),
                type: stringValue(raw["type"]),
                accessToken: stringValue(credentials["access_token"]),
                refreshToken: stringValue(credentials["refresh_token"]),
                idToken: stringValue(credentials["id_token"]),
                accountID: stringValue(credentials["account_id"]) ?? stringValue(credentials["chatgpt_account_id"]),
                clientID: stringValue(credentials["client_id"])
            )
        }
    }

    /// Converts a Sub2API OpenAI OAuth account into a Codex `auth.json` payload.
    /// The export does not carry an `id_token`, so one refresh exchange is performed
    /// to obtain it; the rotated tokens are written into the returned credential.
    public static func buildCredential(
        for account: Sub2APIImportAccount,
        exchanger: TokenExchanger = { try await exchangeRefreshToken(refreshToken: $0, clientID: $1) },
        now: Date = Date()
    ) async throws -> Data {
        guard let initialRefresh = account.refreshToken, !initialRefresh.isEmpty else {
            throw Sub2APIImportError.missingRefreshToken
        }
        var idToken = account.idToken ?? ""
        var accessToken = account.accessToken ?? ""
        var refreshToken = initialRefresh

        if idToken.isEmpty {
            let clientID = (account.clientID?.isEmpty == false ? account.clientID : nil) ?? defaultClientID
            let exchanged = try await exchanger(initialRefresh, clientID)
            guard let newID = exchanged.id_token?.trimmedFast(), !newID.isEmpty else {
                throw Sub2APIImportError.missingIDToken
            }
            idToken = newID
            if let replacedAccess = exchanged.access_token?.trimmedFast(), !replacedAccess.isEmpty {
                accessToken = replacedAccess
            }
            if let rotatedRefresh = exchanged.refresh_token?.trimmedFast(), !rotatedRefresh.isEmpty {
                refreshToken = rotatedRefresh
            }
        }
        guard !accessToken.isEmpty else { throw Sub2APIImportError.missingAccessToken }

        let claims = claimsFromIDToken(idToken)
        let accountID: String
        if let provided = account.accountID, !provided.isEmpty {
            if let claimed = claims.accountID, claimed != provided {
                throw Sub2APIImportError.accountMismatch
            }
            accountID = provided
        } else if let claimed = claims.accountID, !claimed.isEmpty {
            accountID = claimed
        } else {
            throw Sub2APIImportError.missingAccountID
        }

        let object: [String: Any] = [
            "auth_mode": "chatgpt",
            "OPENAI_API_KEY": NSNull(),
            "tokens": [
                "id_token": idToken,
                "access_token": accessToken,
                "refresh_token": refreshToken,
                "account_id": accountID,
            ],
            "last_refresh": ISO8601Timestamp.format(now) ?? ISO8601DateFormatter().string(from: now),
        ]
        do {
            return try JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted])
        } catch {
            throw Sub2APIImportError.invalidJSON
        }
    }

    /// Exchanges a Sub2API refresh_token for a full OpenAI token set (including `id_token`).
    public static func exchangeRefreshToken(refreshToken: String, clientID: String) async throws -> Sub2APIOAuthTokens {
        var request = URLRequest(
            url: oauthTokenEndpoint,
            cachePolicy: .reloadIgnoringLocalCacheData,
            timeoutInterval: 25
        )
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let body: [String: String] = [
            "client_id": clientID,
            "grant_type": "refresh_token",
            "refresh_token": refreshToken,
            "scope": "openid profile email",
        ]
        do {
            request.httpBody = try JSONSerialization.data(withJSONObject: body, options: [])
        } catch {
            throw Sub2APIImportError.refreshFailed
        }

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await URLSession.shared.data(for: request)
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            throw Sub2APIImportError.refreshFailed
        }
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw Sub2APIImportError.refreshFailed
        }
        guard let tokens = try? JSONDecoder().decode(Sub2APIOAuthTokens.self, from: data) else {
            throw Sub2APIImportError.refreshFailed
        }
        return tokens
    }

    private static func claimsFromIDToken(_ token: String) -> (email: String?, accountID: String?) {
        let parts = token.split(separator: ".")
        guard parts.count >= 2 else { return (nil, nil) }
        var payload = String(parts[1])
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while payload.count % 4 != 0 { payload.append("=") }
        guard let data = Data(base64Encoded: payload),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return (nil, nil)
        }
        let auth = root["https://api.openai.com/auth"] as? [String: Any]
        return (
            (root["email"] as? String)?.trimmedFast(),
            (auth?["chatgpt_account_id"] as? String)?.trimmedFast()
        )
    }

    private static func stringValue(_ value: Any?) -> String? {
        if let text = value as? String {
            let trimmed = text.trimmedFast()
            return trimmed.isEmpty ? nil : trimmed
        }
        if let number = value as? NSNumber {
            return number.stringValue
        }
        return nil
    }
}
