import Foundation
import SQLite3
import Testing
@testable import ThreadlineTEECore

/// A graph.db comes back sealed to this Mac, but what is in it was written by the machine that made it. Nothing in the file may stop the app.
/// Every person and number here is made up.
@Suite struct LocalGraphV2HostileFileTests {
    /// Both search tables as a build makes them.
    private static let searchTables = """
    CREATE VIRTUAL TABLE entity_search USING fts5(entity_id UNINDEXED,name,aliases,note,tokenize='unicode61 remove_diacritics 2');
    INSERT INTO entity_search VALUES ('p1', 'Ione Sable', '', ''), ('p2', 'Orin Kestrel', '', '');
    CREATE VIRTUAL TABLE episode_search USING fts5(
        episode_id UNINDEXED,
        title,
        primary_place_name,
        snippet,
        tokenize='unicode61 remove_diacritics 2'
    );
    """
    /// Never runs out of rows.
    private static let endlessView = """
    CREATE VIEW endless AS WITH RECURSIVE s(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM s) SELECT n AS id, 'x' AS body FROM s;
    """

    /// Has every table a search table of its own has, and still reads its rows from somewhere else.
    private static let searchTableThatReadsAnother = """
    CREATE TABLE elsewhere(id INTEGER PRIMARY KEY, body TEXT);
    CREATE TABLE entity_search_content(id INTEGER PRIMARY KEY, c0 TEXT);
    CREATE VIRTUAL TABLE entity_search USING fts5(body, content='elsewhere', content_rowid='id');
    """

    /// An owner, two friends and a tie to each. `keys: false` leaves out the primary keys, so that a person can be written twice.
    private static func graph(keys: Bool = true) -> String {
        let key = keys ? " PRIMARY KEY" : ""
        return """
        CREATE TABLE schema_meta(key TEXT PRIMARY KEY, value TEXT);
        INSERT INTO schema_meta VALUES ('schema_version', '2.0');
        CREATE TABLE entities(id TEXT\(key), type TEXT, preferred_name TEXT, status TEXT, identity_kind TEXT, is_global INTEGER, note TEXT);
        INSERT INTO entities VALUES ('owner','PERSON','Avery Morgan','named','owner',1,NULL), ('p1','PERSON','Ione Sable','named','contact',1,NULL),
            ('p2','PERSON','Orin Kestrel','named','contact',1,NULL);
        CREATE TABLE entity_metrics(entity_id TEXT\(key), is_global INTEGER, pagerank REAL, closeness_score REAL, friend_pr_pct INTEGER, ego_seen_count INTEGER);
        INSERT INTO entity_metrics VALUES ('owner',1,0.5,0,NULL,0), ('p1',1,0.3,2,90,0), ('p2',1,0.2,1,50,0);
        CREATE TABLE entity_bios(entity_id TEXT\(key), long_description TEXT, milestones_json TEXT);
        INSERT INTO entity_bios VALUES ('p1','An invented biography.','[]');
        CREATE TABLE edges_with_status(subject_entity_id TEXT, object_entity_id TEXT, predicate TEXT, qualifier TEXT, status TEXT, event_date TEXT, first_seen TEXT,
            ended_at TEXT, is_stale_plan INTEGER, seen_count INTEGER, evidence_messages INTEGER);
        INSERT INTO edges_with_status VALUES ('owner','p1','friend_of',NULL,'active',NULL,'2021-05',NULL,0,2,40), ('owner','p2','friend_of',NULL,'active',NULL,'2021-06',NULL,0,3,7);
        CREATE INDEX idx_ews_obj_pred_st ON edges_with_status(object_entity_id, predicate, status);
        """
    }

    /// `edits` are made to the bytes of the finished file, each to a text of the same length: SQLite writes none of these, and whoever sends a
    /// file is not bound by that.
    private func file(_ sql: String, edits: [(String, String)] = []) throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("hostile-graph-\(UUID().uuidString).db")
        var db: OpaquePointer?
        try #require(sqlite3_open(url.path, &db) == SQLITE_OK)
        let isMade = sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK, message = String(cString: sqlite3_errmsg(db))
        sqlite3_close(db)
        try #require(isMade, "\(message)")
        var bytes = try Data(contentsOf: url)
        for (old, new) in edits {
            try #require(old.utf8.count == new.utf8.count && bytes.range(of: Data(old.utf8)) != nil, "\(old)")
            while let range = bytes.range(of: Data(old.utf8)) { bytes.replaceSubrange(range, with: Data(new.utf8)) }
        }
        if !edits.isEmpty { try bytes.write(to: url) }
        return url
    }

    @Test func messageCountsThatDoNotFitAreClampedInsteadOfStoppingTheApp() throws {
        let url = try file(Self.graph() + """
        INSERT INTO edges_with_status VALUES ('owner','p1','friend_of','close','active',NULL,'2021-07',NULL,0,1,9223372036854775807),
            ('owner','p1','friend_of','old','active',NULL,'2021-08',NULL,0,9223372036854775807,1),
            ('p1','p2','friend_of',NULL,'active',NULL,'2021-08',NULL,0,-9223372036854775808,-9223372036854775808);
        UPDATE entity_metrics SET ego_seen_count = -9223372036854775808 WHERE entity_id = 'p2';
        UPDATE entity_metrics SET ego_seen_count = 9223372036854775807 WHERE entity_id = 'owner';
        """)
        defer { try? FileManager.default.removeItem(at: url) }
        let reader = try LocalGraphV2Reader(fileURL: url)

        let people = reader.loadPeopleSummaries()
        #expect(people.map(\.id) == ["owner", "p1", "p2"])
        #expect(people.first { $0.id == "p1" }?.messageCount == 2_000_000_040)
        #expect(people.first { $0.id == "p2" }?.messageCount == 7, "a count below nothing adds nothing")
        #expect(people.first { $0.id == "owner" }?.messageCount == 1_000_000_000)
        #expect(try reader.loadPerson(id: "p1")?.messageCount == 2_000_000_040)
        #expect(reader.loadRelationships(forEntityID: "p1").allSatisfy { (0...1_000_000_000).contains($0.seenCount) })
        #expect(LocalGraphV2Reader.addCounts(.max, 1) == .max)
    }

    /// The page adds up every tie of one kind between the same two people: into the newest one, whether that comes first (Orin) or last (Ione).
    @Test func messageCountsThatDoNotFitAreClampedOnThePageToo() throws {
        let most = "9223372036854775807"
        let url = try file(Self.graph() + """
        INSERT INTO edges_with_status VALUES ('owner','p1','romantic',NULL,'active',NULL,'2021-07',NULL,0,1,\(most)), ('p1','owner','romantic',NULL,'active',NULL,'2021-08',NULL,0,\(most),1),
            ('owner','p2','romantic',NULL,'active',NULL,'2021-08',NULL,0,1,\(most)), ('p2','owner','romantic',NULL,'active',NULL,'2021-07',NULL,0,\(most),1),
            ('p1','p2','studied_at',NULL,'active',NULL,'2021-07',NULL,0,\(most),1);
        """)
        defer { try? FileManager.default.removeItem(at: url) }
        let reader = try LocalGraphV2Reader(fileURL: url)

        let page = try #require(try JSONSerialization.jsonObject(with: reader.loadClassicKGJSON()) as? [String: Any])
        let owner = try #require((page["entities"] as? [[String: Any]])?.first { $0["id"] as? String == "owner" })
        let fields = try #require((owner["card"] as? [String: Any])?["fields"] as? [[String: Any]])
        let partners = try #require(fields.first { $0["label"] as? String == "Partner" }?["items"] as? [[String: Any]])
        #expect(Set(partners.compactMap { $0["id"] as? String }) == ["p1", "p2"])
        #expect(partners.map { $0["mentions"] as? Int } == [2_000_000_000, 2_000_000_000])
        #expect(try reader.loadStudies()["p1"]?.map(\.seenCount) == [1_000_000_000])
    }

    @Test func aPersonWrittenTwiceIsReadOnceFromTheFirstRow() throws {
        let url = try file(Self.graph(keys: false) + """
        INSERT INTO entities VALUES ('p1','PERSON','Someone Else','named','contact',1,NULL);
        INSERT INTO entity_metrics VALUES ('p1',1,0.1,2,90,0);
        INSERT INTO entity_bios VALUES ('p1','Another biography.','[]');
        """)
        defer { try? FileManager.default.removeItem(at: url) }
        let reader = try LocalGraphV2Reader(fileURL: url)

        for people in [reader.loadPeopleSummaries(), try reader.loadAskPeople(), try reader.loadAllPeople()] {
            #expect(people.map(\.id) == ["owner", "p1", "p2"])
            #expect(people.first { $0.id == "p1" }?.name == "Ione Sable")
            #expect(people.first { $0.id == "p1" }?.pagerank == 0.3)
        }
    }

    @Test(arguments: [
        endlessView + "CREATE VIRTUAL TABLE zz USING fts5(body, content='endless', content_rowid='id');",
        endlessView + "CREATE VIRTUAL TABLE entity_search USING fts5(body, content='endless', content_rowid='id');",
        endlessView + "CREATE VIRTUAL TABLE episode_search USING fts5(body, content = \"endless\", content_rowid = \"id\");",
        endlessView,
        "CREATE VIRTUAL TABLE entity_search USING fts5(body, content='');",
        searchTableThatReadsAnother,
        "CREATE VIRTUAL TABLE other_search USING fts5(body);",
        "CREATE VIRTUAL TABLE entity_search USING fts4(body);",
        "CREATE TRIGGER later AFTER INSERT ON entities BEGIN DELETE FROM entities; END;",
        // One value of this column can take as long to work out as the file likes.
        "ALTER TABLE entities ADD COLUMN slow TEXT GENERATED ALWAYS AS (length(hex(zeroblob(1000)))) VIRTUAL;",
    ])
    func aGraphThatRunsSQLOfItsOwnIsRefusedAtInstall(_ extra: String) throws {
        let url = try file(Self.graph() + extra)
        defer { try? FileManager.default.removeItem(at: url) }
        #expect {
            try LocalGraphV2Reader.validateCompatibility(at: url)
        } throws: { error in
            if case LocalGraphV2Error.integrityCheckFailed = error { return true }
            return false
        }
    }

    /// Installed before the check above existed: it opens, and what the file chose to run is left alone.
    @Test(arguments: [
        "CREATE VIRTUAL TABLE zz USING fts5(body, content='endless', content_rowid='id');",
        "CREATE VIRTUAL TABLE entity_search USING fts5(body, content='endless', content_rowid='id');",
        "CREATE VIRTUAL TABLE episode_search USING fts5(body, content='endless', content_rowid='id');",
        searchTableThatReadsAnother,
        "CREATE TABLE zz(body TEXT, slow TEXT GENERATED ALWAYS AS (length(hex(zeroblob(1000)))) VIRTUAL);",
    ])
    func anInstalledGraphThatRunsSQLOfItsOwnStillOpens(_ extra: String) throws {
        let url = try file(Self.graph() + Self.endlessView + extra)
        defer { try? FileManager.default.removeItem(at: url) }
        let reader = try LocalGraphV2Reader(fileURL: url)

        let summary = try reader.inspectSummary(requiredTables: ["entities"])
        #expect(summary.rowCounts["entities"] == 3 && summary.rowCounts["edges_with_status"] == 2)
        #expect(Set(summary.tables).isDisjoint(with: ["zz", "entity_search", "episode_search", "endless"]))
        for table in ["zz", "entity_search", "episode_search", "endless"] {
            #expect(throws: LocalGraphV2Error.missingRequiredTables([table])) { try reader.previewRows(table: table) }
        }
        #expect(reader.loadPeopleSummaries().map(\.id) == ["owner", "p1", "p2"])
        #expect(try !reader.loadClassicKGJSON().isEmpty)
    }

    /// SQLite compares the kind of an entry with its SQL without looking at the case, allows a comment between two words of it, and lets a search
    /// table read whatever goes by the name of its own storage.
    @Test func aFileEditedByHandHidesNothingFromTheCheck() throws {
        let hidden: [(sql: String, edits: [(String, String)])] = [
            ("", [("viewendlessendless", "VIEWendlessendless")]),
            ("CREATE VIRTUAL TABLE zz USING          fts5(body, content='endless', content_rowid='id');",
             [("CREATE VIRTUAL TABLE zz USING          fts5", "CREATE /*TABLE*/VIRTUAL TABLE zz USING fts5")]),
            ("CREATE VIRTUAL TABLE episode_search USING fts5(body); CREATE VIEW episode_search_swapped AS SELECT * FROM endless;",
             [("episode_search_content", "episode_search_removed"), ("episode_search_swapped", "episode_search_content")]),
        ]
        for (sql, edits) in hidden {
            let url = try file(Self.graph() + Self.endlessView + sql, edits: edits)
            defer { try? FileManager.default.removeItem(at: url) }
            let reader = try LocalGraphV2Reader(fileURL: url)
            #expect(try reader.inspectSummary().tables.contains("entities"), "the file is still one SQLite reads")
            #expect(try Set(reader.tableNames()).isDisjoint(with: ["zz", "endless", "episode_search", "episode_search_content"]))
            #expect(reader.loadPeopleSummaries().map(\.id) == ["owner", "p1", "p2"])
            #expect(throws: LocalGraphV2Error.integrityCheckFailed("a view, trigger, virtual table or generated column that no build makes")) {
                try LocalGraphV2Reader.validateCompatibility(at: url)
            }
        }
    }

    /// Ordinary tables can ask for a read without end too: 3,000 rows for one person in each of three tables that are joined.
    private static let endlessJoins: String = {
        let rows = "WITH RECURSIVE s(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM s WHERE n<3000) SELECT"
        return graph(keys: false) + """
        CREATE TABLE person_cards AS SELECT 'p1' AS entity_id, 'Ione Sable' AS preferred_name, 'contact' AS identity_kind, 1 AS is_global, '' AS ego_rel_roles, 1 AS is_friend,
            0 AS is_family, NULL AS family_qualifier, 0 AS is_coworker, 0 AS has_active_romantic, 0 AS has_ended_romantic_with_ego, 0 AS is_unresolved_handle,
            NULL AS current_city, NULL AS current_work, NULL AS current_school, NULL AS current_partner, NULL AS current_partner_status, NULL AS top_interests_json,
            NULL AS active_mutuals_json, NULL AS birthday_mmdd, NULL AS birthday_label, NULL AS allergies_json, NULL AS short_bio, NULL AS lately_text,
            NULL AS lately_as_of_ym, '' AS compact_card_md, '[]' AS facets_json FROM (\(rows) n FROM s);
        INSERT INTO entity_metrics \(rows) 'p1',1,0.1,2,90,0 FROM s;
        INSERT INTO entity_bios \(rows) 'p1','An invented biography.','[]' FROM s;
        """
    }()

    @Test func aReadWithoutEndFailsAtTheLimitAndLeavesTheRestReadable() throws {
        let url = try file(Self.endlessJoins)
        defer { try? FileManager.default.removeItem(at: url) }
        let reader = try LocalGraphV2Reader(fileURL: url, statementSeconds: 0.2)

        #expect(throws: LocalGraphV2Error.queryFailed("time limit")) { try reader.loadPerson(id: "p1") }
        // A launch reads many things one after another: once the file has shown what it is, the next ones do not get the full time again.
        let start = clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID)
        #expect(throws: LocalGraphV2Error.queryFailed("time limit")) { try reader.loadAllPeople() }
        #expect(clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID) - start < 100_000_000)
        #expect(try reader.inspectSummary().rowCounts["entity_metrics"] == 3_003)
        #expect(try reader.loadPerson(id: "p2")?.name == "Orin Kestrel")
    }

    /// Installed, it would hold the app at every launch.
    @Test func aGraphThatIsSlowToReadAtLaunchIsRefusedAtInstall() throws {
        let url = try file(Self.endlessJoins)
        defer { try? FileManager.default.removeItem(at: url) }
        #expect(throws: LocalGraphV2Error.integrityCheckFailed("reading it takes too long")) {
            try LocalGraphV2Reader.validateCompatibility(at: url, statementSeconds: 0.2)
        }
        // Reads that are each too short to be stopped count together.
        let short = try file("CREATE TABLE entities(id TEXT PRIMARY KEY, type TEXT, preferred_name TEXT); INSERT INTO entities VALUES ('p1','PERSON','Ione Sable');")
        defer { try? FileManager.default.removeItem(at: short) }
        try LocalGraphV2Reader.validateCompatibility(at: short, statementSeconds: 0.2)
        #expect(throws: LocalGraphV2Error.integrityCheckFailed("reading it takes too long")) {
            try LocalGraphV2Reader.validateCompatibility(at: short, statementSeconds: 0)
        }
    }

    /// The time grows with the file, so that a small one cannot hold the app for as long as the largest may need.
    @Test func theTimeForAStatementGrowsWithTheFile() {
        #expect(LocalGraphV2Reader.statementSeconds(bytes: 0) == 5)
        #expect(LocalGraphV2Reader.statementSeconds(bytes: 100_000_000) == 10)
        #expect(LocalGraphV2Reader.statementSeconds(bytes: .max) == 30)
    }

    /// The rows read before the limit are not all there are.
    @Test func aPreviewThatIsStoppedFailsInsteadOfShowingAPartOfTheRows() throws {
        let url = try file("CREATE TABLE entities(id INTEGER, name TEXT); WITH RECURSIVE s(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM s WHERE n<500) INSERT INTO entities SELECT n, 'x' FROM s;")
        defer { try? FileManager.default.removeItem(at: url) }
        #expect(try LocalGraphV2Reader(fileURL: url).previewRows(table: "entities", limit: 500).count == 500)
        #expect(throws: LocalGraphV2Error.queryFailed("time limit")) {
            try LocalGraphV2Reader(fileURL: url, statementSeconds: 0).previewRows(table: "entities", limit: 500)
        }
    }

    /// A second layer behind the checks above, so no file shows whether it is there.
    @Test func aConnectionTrustsNoSQLInTheFileWritesNothingAndAttachesNothing() throws {
        var db: OpaquePointer?
        try #require(sqlite3_open(":memory:", &db) == SQLITE_OK)
        let limit = LocalGraphV2Reader.guardConnection(try #require(db), seconds: 1)
        defer { withExtendedLifetime(limit) { _ = sqlite3_close(db) } }
        func number(_ sql: String) -> Int32 {
            var stmt: OpaquePointer?
            defer { sqlite3_finalize(stmt) }
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, sqlite3_step(stmt) == SQLITE_ROW else { return -1 }
            return sqlite3_column_int(stmt, 0)
        }
        #expect(number("PRAGMA trusted_schema;") == 0)
        #expect(number("PRAGMA query_only;") == 1)
        #expect(sqlite3_exec(db, "ATTACH ':memory:' AS other;", nil, nil, nil) != SQLITE_OK)
    }

    /// The limit is for one statement: a reader that is used all day never reaches it.
    @Test func manyShortReadsDoNotAddUpToTheLimit() throws {
        let url = try file(Self.graph() + Self.searchTables)
        defer { try? FileManager.default.removeItem(at: url) }
        let reader = try LocalGraphV2Reader(fileURL: url, statementSeconds: 0.1)
        let start = clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID)
        while clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID) - start < 300_000_000 {
            #expect(try reader.inspectSummary().rowCounts["entity_search"] == 2)
            #expect(try reader.loadAllPeople().count == 3)
        }
    }

    /// A view under the name of a table the reader needs is not that table.
    @Test func aViewInPlaceOfATableIsNotRead() throws {
        let url = try file(Self.endlessView + "CREATE TABLE entity_names(entity_id TEXT, name TEXT);"
            + "CREATE VIEW entities AS SELECT id, 'PERSON' AS type, body AS preferred_name FROM endless;")
        defer { try? FileManager.default.removeItem(at: url) }
        let reader = try LocalGraphV2Reader(fileURL: url)
        #expect(try reader.loadPersonNames().isEmpty)
        #expect(reader.loadPeopleSummaries().isEmpty)
    }

    @Test(arguments: [
        graph() + searchTables,
        // The first graphs had one search table and no `schema_meta`, `identity_kind` or `is_global`.
        """
        CREATE TABLE entities(id TEXT PRIMARY KEY,type TEXT,preferred_name TEXT,status TEXT,note TEXT);
        INSERT INTO entities VALUES ('owner','PERSON','Avery Morgan','named',NULL), ('p1','PERSON','Ione Sable','named','An invented note.');
        CREATE TABLE edges_with_status(subject_entity_id TEXT, object_entity_id TEXT, predicate TEXT, qualifier TEXT, status TEXT, seen_count INTEGER);
        INSERT INTO edges_with_status VALUES ('owner','p1','friend_of',NULL,'active',4);
        CREATE TABLE graph_manifest(id INTEGER PRIMARY KEY, manifest_json TEXT);
        INSERT INTO graph_manifest VALUES (1, '{"owner_id":"owner"}');
        CREATE VIRTUAL TABLE entity_search USING fts5(entity_id UNINDEXED,name,aliases,note,tokenize='unicode61 remove_diacritics 2');
        INSERT INTO entity_search VALUES ('p1', 'Ione Sable', '', 'An invented note.');
        """,
        // No build makes this one, but it opened before: an ordinary table by the name of a search table.
        graph() + "CREATE TABLE entity_search(entity_id TEXT, name TEXT); INSERT INTO entity_search VALUES ('p1', 'Ione Sable');",
    ])
    func aGraphABuildMakesInstallsAndIsCountedInFull(_ sql: String) throws {
        let url = try file(sql)
        defer { try? FileManager.default.removeItem(at: url) }
        try LocalGraphV2Reader.validateCompatibility(at: url)

        let reader = try LocalGraphV2Reader(fileURL: url)
        let summary = try reader.inspectSummary(requiredTables: ["entities"])
        var db: OpaquePointer?
        try #require(sqlite3_open_v2(url.path, &db, SQLITE_OPEN_READONLY, nil) == SQLITE_OK)
        defer { sqlite3_close(db) }
        func strings(_ sql: String) -> [String] {
            var stmt: OpaquePointer?
            defer { sqlite3_finalize(stmt) }
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return [] }
            var out: [String] = []
            while sqlite3_step(stmt) == SQLITE_ROW { out.append(String(cString: sqlite3_column_text(stmt, 0))) }
            return out
        }
        let every = strings("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name;")
        #expect(try reader.tableNames() == every)
        #expect(summary.tables == every.filter { !$0.hasPrefix("episode") })
        #expect(summary.tables.contains("entity_search"))
        for table in summary.tables { #expect(strings("SELECT COUNT(*) FROM \(table);") == [String(summary.rowCounts[table] ?? -1)], "\(table)") }
        #expect(try reader.previewRows(table: "entity_search").first?.values["entity_id"] == "p1")
        #expect(reader.loadPeopleSummaries().contains { $0.id == "p1" && $0.name == "Ione Sable" && $0.relationshipCount == 1 })
    }
}
