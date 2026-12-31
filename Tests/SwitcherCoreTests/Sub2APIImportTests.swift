import Foundation
import Testing
@testable import SwitcherCore

private final class ExchangeRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var calls: [(String, String)] = []

    func record(_ refreshToken: String, _ clientID: String) {
        lock.lock()
        calls.append((refreshToken, clientID))
        lock.unlock()
    }

    var all: [(String, String)] {
        lock.lock()
        defer { lock.unlock() }
        return calls
    }
}

struct Sub2APIImportTests {
    private func exportJSON(includeIDToken: Bool = false) throws -> Data {
        var credentials: [String: Any] = [
            "access_token": "access-old",
            "refresh_token": "refresh-old",
            "account_id": "acct-123",
            "chatgpt_account_id": "acct-123",
            "client_id": "client-1",
            "plan_type": "plus",
            "chatgpt_plan_type": "plus",
        ]
        if includeIDToken {
            credentials["id_token"] = try TestAuthFixture.jwtToken(claims: [
                "email": "import-user@example.test",
                "https://api.openai.com/auth": ["chatgpt_account_id": "acct-123"],
            ])
        }
        let account: [String: Any] = [
            "name": "import-user@example.test",
            "platform": "openai",
            "type": "oauth",
            "credentials": credentials,
        ]
        return try JSONSerialization.data(withJSONObject: [
            "type": "sub2api-data",
            "version": 1,
            "proxies": [],
            "accounts": [account],
        ])
    }

    @Test func parsesSub2APIEnvelope() throws {
        let entries = try Sub2APIImport.parse(try exportJSON())
        #expect(entries.count == 1)
        #expect(entries[0].email == "import-user@example.test")
        #expect(entries[0].accountID == "acct-123")
        #expect(entries[0].refreshToken == "refresh-old")
        #expect(entries[0].isOpenAIOAuth)
    }

    @Test func rejectsFilesWithoutAccounts() throws {
        #expect(throws: Sub2APIImportError.self) {
            try Sub2APIImport.parse(Data("{\"hello\":1}".utf8))
        }
    }

    @Test func exchangesRefreshTokenAndBuildsCodexCredential() async throws {
        let entry = try #require(try Sub2APIImport.parse(try exportJSON()).first)
        let newIDToken = try TestAuthFixture.jwtToken(claims: [
            "email": "import-user@example.test",
            "https://api.openai.com/auth": [
                "chatgpt_account_id": "acct-123",
                "chatgpt_plan_type": "plus",
            ],
        ])
        let recorder = ExchangeRecorder()
        let data = try await Sub2APIImport.buildCredential(
            for: entry,
            exchanger: { refresh, client in
                recorder.record(refresh, client)
                return Sub2APIOAuthTokens(
                    id_token: newIDToken,
                    access_token: "access-new",
                    refresh_token: "refresh-new",
                    expires_in: 864000
                )
            },
            now: Date(timeIntervalSince1970: 1_700_000_000)
        )
        #expect(recorder.all.count == 1)
        #expect(recorder.all.first?.0 == "refresh-old")
        #expect(recorder.all.first?.1 == "client-1")
        let parsed = try ParsedCredential.decode(data)
        #expect(parsed.email == "import-user@example.test")
        #expect(parsed.selectedAccountID == "acct-123")
        #expect(parsed.rawAccessToken == "access-new")
        #expect(parsed.rawRefreshToken == "refresh-new")
    }

    @Test func keepsExistingIDTokenWithoutRefreshing() async throws {
        let entry = try #require(try Sub2APIImport.parse(try exportJSON(includeIDToken: true)).first)
        let recorder = ExchangeRecorder()
        let data = try await Sub2APIImport.buildCredential(
            for: entry,
            exchanger: { refresh, client in
                recorder.record(refresh, client)
                throw Sub2APIImportError.refreshFailed
            }
        )
        #expect(recorder.all.isEmpty)
        let parsed = try ParsedCredential.decode(data)
        #expect(parsed.rawAccessToken == "access-old")
        #expect(parsed.rawRefreshToken == "refresh-old")
    }
}
