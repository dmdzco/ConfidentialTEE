// LocalGraphV2ReaderTests.swift — Tests for LocalGraphV2Reader rich Schema v2 queries
// against invented data in the tables and columns the reader queries.
import Foundation
import SQLite3
import Testing
@testable import ThreadlineTEECore

struct LocalGraphV2ReaderTests {
    @Test func aRowScanThatFailsForWantOfRoomIsADiskFullErrorAndAnyOtherFailureIsNot() {
        let ioErrWrite = SQLITE_IOERR | (3 << 8)
        let ioErrTruncate = SQLITE_IOERR | (6 << 8)
        let ioErrRead = SQLITE_IOERR | (1 << 8)
        // SQLite reports a full disk as SQLITE_FULL; a write or truncate of a temporary file that failed in another way (a quota) as an I/O error.
        #expect(LocalGraphV2Reader.rowScanError(code: SQLITE_FULL, extendedCode: SQLITE_FULL) == .diskFull)
        #expect(LocalGraphV2Reader.rowScanError(code: SQLITE_IOERR, extendedCode: ioErrWrite) == .diskFull)
        #expect(LocalGraphV2Reader.rowScanError(code: SQLITE_IOERR, extendedCode: ioErrTruncate) == .diskFull)
        #expect(LocalGraphV2Reader.rowScanError(code: ioErrWrite, extendedCode: ioErrWrite) == .diskFull, "with extended result codes on")
        // Nothing else is called a full disk.
        #expect(LocalGraphV2Reader.rowScanError(code: SQLITE_IOERR, extendedCode: ioErrRead) == .queryFailed("row scan"))
        #expect(LocalGraphV2Reader.rowScanError(code: SQLITE_ERROR, extendedCode: SQLITE_ERROR) == .queryFailed("row scan"))
        #expect(LocalGraphV2Reader.rowScanError(code: SQLITE_CORRUPT, extendedCode: SQLITE_CORRUPT) == .queryFailed("row scan"))
        #expect(LocalGraphV2Reader.rowScanError(code: SQLITE_BUSY, extendedCode: SQLITE_BUSY) == .queryFailed("row scan"))
    }

    private func makeFullSchemaV2Database(includeLegacyEpisodes: Bool = true, extraSQL: String = "") throws -> Data {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("test-full-schema-v2-\(UUID().uuidString).db")
        defer { try? FileManager.default.removeItem(at: tmp) }

        var db: OpaquePointer?
        #expect(sqlite3_open(tmp.path, &db) == SQLITE_OK)
        defer { if let db { sqlite3_close(db) } }

        let ddl = """
        CREATE TABLE entities(
            id TEXT PRIMARY KEY,
            type TEXT,
            preferred_name TEXT,
            status TEXT,
            identity_kind TEXT NOT NULL DEFAULT 'local',
            is_global INTEGER NOT NULL DEFAULT 1,
            note TEXT
        );
        CREATE TABLE entity_names(entity_id TEXT, name TEXT);
        CREATE TABLE rel_summaries(
            id TEXT PRIMARY KEY,
            subject_entity_id TEXT,
            object_entity_id TEXT,
            period TEXT,
            source TEXT,
            summary TEXT
        );
        CREATE TABLE graph_manifest(id INTEGER PRIMARY KEY, manifest_json TEXT);
        CREATE TABLE edges_with_status(
            subject_entity_id TEXT, subject_name TEXT, predicate TEXT, qualifier TEXT, qualifier_inverse TEXT,
            object_entity_id TEXT, object_name TEXT, event_date TEXT, first_seen TEXT, last_seen TEXT,
            seen_count INTEGER, evidence_messages INTEGER, status TEXT, started_at TEXT, ended_at TEXT,
            status_reason TEXT, is_stale_plan INTEGER
        );
        CREATE TABLE entity_metrics(
            entity_id TEXT PRIMARY KEY REFERENCES entities(id),
            is_global INTEGER NOT NULL DEFAULT 1,
            pagerank REAL NOT NULL DEFAULT 0.0,
            friend_pr_pct INTEGER,
            ego_seen_count INTEGER NOT NULL DEFAULT 0,
            active_1on1_months INTEGER NOT NULL DEFAULT 0,
            last_direct_ym TEXT,
            closeness_score REAL NOT NULL DEFAULT 0.0
        );
        CREATE TABLE person_cards(
            entity_id TEXT PRIMARY KEY REFERENCES entities(id),
            preferred_name TEXT NOT NULL,
            identity_kind TEXT NOT NULL DEFAULT 'local',
            is_global INTEGER NOT NULL DEFAULT 1,
            ego_rel_roles TEXT NOT NULL DEFAULT '',
            is_friend INTEGER NOT NULL DEFAULT 0,
            is_family INTEGER NOT NULL DEFAULT 0,
            family_qualifier TEXT,
            is_coworker INTEGER NOT NULL DEFAULT 0,
            has_active_romantic INTEGER NOT NULL DEFAULT 0,
            has_ended_romantic_with_ego INTEGER NOT NULL DEFAULT 0,
            is_unresolved_handle INTEGER NOT NULL DEFAULT 0,
            current_city TEXT,
            current_work TEXT,
            current_school TEXT,
            current_partner TEXT,
            current_partner_status TEXT,
            top_interests_json TEXT,
            active_mutuals_json TEXT,
            birthday_mmdd TEXT,
            birthday_label TEXT,
            allergies_json TEXT,
            diet_json TEXT,
            short_bio TEXT,
            lately_text TEXT,
            lately_as_of_ym TEXT,
            compact_card_md TEXT NOT NULL,
            facets_json TEXT NOT NULL DEFAULT '[]'
        );
        CREATE TABLE entity_bios(
            entity_id TEXT PRIMARY KEY REFERENCES entities(id),
            long_description TEXT NOT NULL,
            milestones_json TEXT NOT NULL DEFAULT '[]'
        );
        CREATE TABLE places_geo(
            place_id TEXT PRIMARY KEY REFERENCES entities(id),
            preferred_name TEXT NOT NULL,
            granularity TEXT NOT NULL,
            canonical_city_id TEXT REFERENCES entities(id),
            metro_id TEXT REFERENCES entities(id),
            metro_name TEXT,
            display_name TEXT NOT NULL,
            is_parent_region INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE person_places(
            person_id TEXT NOT NULL REFERENCES entities(id),
            metro_id TEXT NOT NULL REFERENCES entities(id),
            role TEXT NOT NULL,
            display_place TEXT NOT NULL,
            PRIMARY KEY (person_id, metro_id, role)
        );
        CREATE TABLE episodes(
            episode_id TEXT PRIMARY KEY
        );
        CREATE TABLE episode_participants(
            episode_id TEXT NOT NULL
        );
        CREATE TABLE episode_places(
            episode_id TEXT NOT NULL
        );
        """
        #expect(sqlite3_exec(db, ddl, nil, nil, nil) == SQLITE_OK)

        let seedSQL = """
        INSERT INTO entities VALUES
            ('p_owner', 'PERSON', 'Alex Rivera', 'named', 'owner', 1, 'Graph owner'),
            ('p_alice', 'PERSON', 'Alice Chen', 'named', 'contact', 1, 'College friend'),
            ('p_bob', 'PERSON', 'Bob Patel', 'named', 'contact', 1, 'Sibling'),
            ('pl_austin', 'PLACE', 'Austin', 'named', 'global', 1, ''),
            ('pl_nyc', 'PLACE', 'New York City', 'named', 'global', 1, ''),
            ('org_acme', 'ORG', 'Acme Robotics', 'named', 'global', 1, '');

        INSERT INTO entity_names VALUES
            ('p_alice', 'Alice'),
            ('p_alice', 'Alice Chen'),
            ('p_bob', 'Bob Patel');

        INSERT INTO entity_metrics VALUES
            ('p_alice', 1, 0.42, 95, 184, 40, '2026-10', 2.8),
            ('p_bob', 1, 0.31, 80, 92, 24, '2026-08', 2.1);

        INSERT INTO entity_bios VALUES
            ('p_alice', 'Alice Chen is a close friend from Austin working on robotics.', '[]'),
            ('p_bob', 'Bob Patel is Alex Rivera''s brother based in New York City.', '[]');

        INSERT INTO person_cards VALUES
            ('p_alice', 'Alice Chen', 'contact', 1, 'friend_of', 1, 0, NULL, 1, 0, 0, 0,
             'Austin, Texas', 'Acme Robotics', 'UT Austin', NULL, NULL,
             '["climbing","espresso"]', '["Bob Patel"]', '04-12', 'April 12', '["peanuts"]', NULL,
             'Friend and robotics engineer in Austin.', 'Training for a half marathon.', '2026-10',
             '**Alice Chen** (Austin, Texas · last contact 2026-09)
        - Bio: Robotics engineer', '[]'),
            ('p_bob', 'Bob Patel', 'contact', 1, 'family_of', 0, 1, 'brother', 0, 0, 0, 0,
             'New York City', NULL, NULL, NULL, NULL,
             '["jazz"]', '["Alice Chen"]', NULL, NULL, NULL, NULL,
             'Brother living in Brooklyn.', NULL, NULL,
             '**Bob Patel** (last contact 2026-07)', '[]');

        INSERT INTO edges_with_status VALUES
            ('p_owner', 'Alex Rivera', 'friend_of', NULL, NULL, 'p_alice', 'Alice Chen', NULL, '2021-01-15', '2026-10-02', 42, 184, 'active', '2021-01-15', NULL, 'supported observation', 0),
            ('p_alice', 'Alice Chen', 'works_at', NULL, NULL, 'org_acme', 'Acme Robotics', NULL, '2023-06-01', '2026-10-01', 15, 20, 'active', '2023-06-01', NULL, 'supported observation', 0),
            ('p_bob', 'Bob Patel', 'family_of', 'brother', 'brother', 'p_owner', 'Alex Rivera', NULL, '2018-03-01', '2026-08-20', 28, 92, 'active', '2018-03-01', NULL, 'supported observation', 0);

        INSERT INTO rel_summaries VALUES
            ('rs_1', 'p_owner', 'p_alice', '2026-10', 'msum_thread', 'Caught up in Austin about robotics prototypes and climbing.'),
            ('rs_2', 'p_owner', 'p_alice', '2025-05', 'msum_thread', 'Older summary from 2025.');

        INSERT INTO places_geo VALUES
            ('pl_austin', 'Austin', 'city', 'pl_austin', 'pl_austin', 'Austin, Texas', 'Austin, Texas', 0),
            ('pl_nyc', 'New York City', 'metro', 'pl_nyc', 'pl_nyc', 'New York City', 'New York City', 0);

        INSERT INTO person_places VALUES
            ('p_alice', 'pl_austin', 'active_resident', 'Austin, Texas'),
            ('p_bob', 'pl_austin', 'frequent_visitor', 'Austin, Texas'),
            ('p_bob', 'pl_nyc', 'active_resident', 'New York City');

        INSERT INTO episodes VALUES
            ('ep_1'),
            ('ep_2');

        INSERT INTO episode_participants VALUES
            ('ep_1'),
            ('ep_1'),
            ('ep_2');

        INSERT INTO episode_places VALUES
            ('ep_1');

        INSERT INTO graph_manifest VALUES
            (1, '{"corpus_end_date":"2026-10-31","owner_id":"p_owner","published_at":"2026-11-01T00:00:00Z","schema_version":2}');
        """
        #expect(sqlite3_exec(db, seedSQL, nil, nil, nil) == SQLITE_OK)
        if !extraSQL.isEmpty {
            #expect(sqlite3_exec(db, extraSQL, nil, nil, nil) == SQLITE_OK)
        }
        if !includeLegacyEpisodes {
            #expect(sqlite3_exec(db, "DELETE FROM episode_places; DELETE FROM episode_participants; DELETE FROM episodes;",
                                 nil, nil, nil) == SQLITE_OK)
        }

        sqlite3_close(db)
        db = nil
        return try Data(contentsOf: tmp)
    }

    /// Only the owner's own monthly conversations count: not group months, years, malformed months, blank notes or other people's threads.
    @Test func contactMonthsComeFromTheOwnersMonthlyConversationNotes() throws {
        let reader = try LocalGraphV2Reader(decryptedBytes: makeFullSchemaV2Database(extraSQL: """
        INSERT INTO rel_summaries VALUES
            ('c1', 'p_owner', 'p_alice', '2025-05', 'msum_thread', '12345'),
            ('c2', 'p_owner', 'p_alice', '2025-06', 'msum_group', 'A group month.'),
            ('c3', 'p_owner', 'p_alice', '2025', 'msum_thread', 'A year.'),
            ('c4', 'p_owner', 'p_alice', '2025-13', 'msum_thread', 'No such month.'),
            ('c5', 'p_owner', 'p_alice', '2025-07', 'msum_thread', '  '),
            ('c6', 'p_bob', 'p_alice', '2025-08', 'msum_thread', 'Someone else.'),
            ('c7', 'p_owner', 'p_owner', '2026-11', 'msum_ego', 'The owner’s own month.');
        """))
        let history = try #require(try reader.loadContactHistory(personID: "p_alice"))
        #expect(history.months.map(\.ym) == ["2025-05", "2026-10"])
        #expect(history.months.first?.noteLength == "Older summary from 2025.".count + 5)
        #expect(history.recordStartYM == "2025-05" && history.recordEndYM == "2026-11")
        #expect(try reader.loadContactSpans() == ["p_alice": LocalGraphContactSpan(monthCount: 2, lastYM: "2026-10")])
        #expect(try reader.loadContactHistory(personID: "p_bob") == nil)
        #expect(try reader.loadContactHistory(personID: "p_owner") == nil)
        #expect(try reader.loadContactHistory(personID: "x' OR 1=1 --") == nil)

        // With two owners, or without the table, there is no telling whose months they are.
        let unclear = try LocalGraphV2Reader(decryptedBytes: makeFullSchemaV2Database(extraSQL: "UPDATE entities SET identity_kind = 'owner' WHERE id = 'p_bob';"))
        #expect(try unclear.loadContactHistory(personID: "p_alice") == nil)
        let missing = try LocalGraphV2Reader(decryptedBytes: makeFullSchemaV2Database(extraSQL: "DROP TABLE rel_summaries;"))
        #expect(try missing.loadContactHistory(personID: "p_alice") == nil && missing.loadContactSpans().isEmpty && missing.loadRecordEndYM() == nil)
    }

    @Test func richSchemaV2QueriesReturnTypedPeopleRelationshipsPlacesAndManifest() throws {
        let bytes = try makeFullSchemaV2Database()
        let reader = try LocalGraphV2Reader(decryptedBytes: bytes)

        // 1. People summaries (ordered by pagerank DESC)
        let people = reader.loadPeopleSummaries(limit: 10)
        #expect(people.count == 3)
        #expect(people[0].id == "p_alice")
        #expect(people[0].name == "Alice Chen")
        #expect(people[0].tier == "friend")
        #expect(people[0].identityKind == "contact")
        #expect(people[0].isGlobal == true)
        #expect(people[0].pagerank == 0.42)
        #expect(people[0].friendPagerankPct == 95)
        #expect(people[0].bio == "Alice Chen is a close friend from Austin working on robotics.")
        #expect(people[0].relationshipCount == 2)
        #expect(people[0].messageCount == 184)
        #expect(people[0].card?.currentCity == "Austin, Texas")
        #expect(people[0].card?.currentWork == "Acme Robotics")
        #expect(people[0].card?.topInterests == ["climbing", "espresso"])
        #expect(people[0].card?.activeMutuals == ["Bob Patel"])
        #expect(people[0].card?.allergies == ["peanuts"])
        #expect(people[0].card?.birthdayMMDD == "04-12")
        #expect(people[0].card?.isFriend == true)

        #expect(people[1].id == "p_bob")
        #expect(people[1].tier == "family")
        #expect(people[1].card?.familyQualifier == "brother")
        #expect(people[2].id == "p_owner")
        #expect(people[2].tier == "owner")

        #expect(reader.loadPeopleSummaries(limit: 1).count == 1)

        // 2. Relationships (outgoing + incoming + rel_summaries + injection safety)
        let aliceEdges = reader.loadRelationships(forEntityID: "p_alice")
        #expect(aliceEdges.count == 2)
        let ownerEdge = try #require(aliceEdges.first { $0.otherID == "p_owner" })
        #expect(ownerEdge.otherName == "Alex Rivera")
        #expect(ownerEdge.predicate == "friend_of")
        #expect(ownerEdge.direction == "incoming")
        #expect(ownerEdge.status == "active")
        #expect(ownerEdge.fromDate == "2021-01-15")
        #expect(ownerEdge.toDate == nil)
        #expect(ownerEdge.seenCount == 42)
        #expect(ownerEdge.summary == "Caught up in Austin about robotics prototypes and climbing.")

        let workEdge = try #require(aliceEdges.first { $0.otherID == "org_acme" })
        #expect(workEdge.direction == "outgoing")
        #expect(workEdge.otherName == "Acme Robotics")
        #expect(workEdge.predicate == "works_at")

        // Bound parameter prevents SQL injection
        #expect(reader.loadRelationships(forEntityID: "' OR '1'='1").isEmpty)

        // Old Schema v2 databases may still have populated episode tables.
        #expect(reader.loadEpisodes(limit: 10).isEmpty)
        #expect(try reader.loadEpisode(id: "ep_2") == nil)
        #expect(reader.loadEvents().isEmpty)

        // 4. Places + person_places aggregation
        let places = reader.loadPlaces(limit: 10)
        #expect(places.count == 2)
        #expect(places[0].id == "pl_austin")
        #expect(places[0].displayName == "Austin, Texas")
        #expect(places[0].metroName == "Austin, Texas")
        #expect(places[0].role == "active_resident")
        #expect(places[0].peopleCount == 2)

        #expect(places[1].id == "pl_nyc")
        #expect(places[1].peopleCount == 1)
        #expect(places[1].role == "active_resident")

        // 5. Manifest summary
        let manifest = reader.loadManifestSummary()
        #expect(manifest["schema_version"] == "2")
        #expect(manifest["owner_id"] == "p_owner")
        #expect(manifest["corpus_end_date"] == "2026-10-31")
        #expect(manifest["published_at"] == "2026-11-01T00:00:00Z")
    }

    @Test func placeResidentsAreTheActiveAndDormantResidentsByPlaceIDAndNotVisitorsOrFormerOnes() throws {
        let reader = try LocalGraphV2Reader(decryptedBytes: makeFullSchemaV2Database(extraSQL: """
            INSERT INTO entities VALUES ('p_cy', 'PERSON', 'Cy Ford', 'named', 'contact', 1, ''),
                                        ('p_di', 'PERSON', 'Di Lane', 'named', 'contact', 1, ''),
                                        ('pl_hidden', 'PLACE', 'Hidden Bay', 'hidden', 'global', 1, '');
            INSERT INTO places_geo VALUES ('pl_hidden', 'Hidden Bay', 'city', 'pl_hidden', 'pl_hidden', 'Hidden Bay', 'Hidden Bay', 0);
            INSERT INTO person_places VALUES
                ('p_cy', 'pl_austin', 'dormant_resident', 'Austin, Texas'),
                ('p_di', 'pl_nyc', 'former_resident', 'New York City'),
                ('p_di', 'pl_hidden', 'active_resident', 'Hidden Bay'),
                ('p_alice', 'pl_nyc', 'planned_resident', 'New York City');
            """))
        let residents = try reader.loadPlaceResidents()
        let byID = Dictionary(uniqueKeysWithValues: residents.map { ($0.id, $0) })
        // Austin: Alice (active) and Cy (dormant); Bob is only a frequent visitor there. New York City: Bob; Di moved away, Alice only plans to.
        #expect(byID["pl_austin"]?.personIDs == ["p_alice", "p_cy"])
        #expect(byID["pl_nyc"]?.personIDs == ["p_bob"])
        #expect(byID["pl_austin"]?.displayName == "Austin, Texas" && byID["pl_austin"]?.metroName == "Austin, Texas")
        // Hidden Bay's entity has a status the classic page drops, so it has no node there; the others do.
        #expect(byID["pl_hidden"]?.personIDs == ["p_di"] && byID["pl_hidden"]?.hasGraphNode == false)
        #expect(byID["pl_austin"]?.hasGraphNode == true && byID["pl_nyc"]?.hasGraphNode == true)
        #expect(Set(residents.map(\.id)) == ["pl_austin", "pl_nyc", "pl_hidden"])

        // The people are the ones with a current residence, in the compact form.
        let people = try reader.loadResidentPeople()
        #expect(Set(people.map(\.id)) == ["p_alice", "p_bob", "p_cy", "p_di"])
        #expect(people.first { $0.id == "p_alice" }?.card?.currentWork == "Acme Robotics")
        #expect(people.first { $0.id == "p_alice" }?.relationshipCount == 0, "compact: no relationship counts")
    }

    @Test func graphNodeIDsAreEveryEntityButTheOnesWhoseStatusThePageDrops() throws {
        let reader = try LocalGraphV2Reader(decryptedBytes: makeFullSchemaV2Database(extraSQL: """
            INSERT INTO entities VALUES ('x1', 'PLACE', 'Gone', 'Suppressed', 'global', 1, ''), ('x2', 'PLACE', 'Noise', 'noise', 'global', 1, '');
            """))
        let ids = try reader.loadGraphNodeIDs()
        #expect(ids.isSuperset(of: ["p_owner", "p_alice", "p_bob", "pl_austin", "pl_nyc", "org_acme"]))
        #expect(!ids.contains("x1") && !ids.contains("x2"), "statuses are compared ignoring case")
        // The same entities the classic page is built from.
        let data = try reader.loadClassicKGJSON()
        let json = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        let pageIDs = Set((json["entities"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String })
        #expect(pageIDs == ids)
    }

    @Test func placeResidentsAreEmptyWithoutPersonPlaces() throws {
        let reader = try LocalGraphV2Reader(decryptedBytes: makeFullSchemaV2Database(extraSQL: "DROP TABLE person_places;"))
        #expect(try reader.loadPlaceResidents().isEmpty)
        #expect(try reader.loadResidentPeople().isEmpty)
        #expect(try !reader.tableNames().contains("person_places"))
    }

    @Test func legacyCardMetadataAndRankingUseIndependentEvidence() throws {
        let old = try LocalGraphV2Reader(decryptedBytes: makeFullSchemaV2Database())
        let current = try LocalGraphV2Reader(decryptedBytes: makeFullSchemaV2Database(includeLegacyEpisodes: false))

        let oldAlice = try old.loadPerson(id: "p_alice")
        let currentAlice = try current.loadPerson(id: "p_alice")
        #expect(oldAlice?.card?.compactCardMarkdown == "**Alice Chen** (Austin, Texas)\n- Bio: Robotics engineer")
        #expect(currentAlice?.card?.compactCardMarkdown.contains("last contact 2026-09") == true)
        #expect(try old.loadPerson(id: "p_bob")?.card?.compactCardMarkdown == "**Bob Patel**")
        #expect(oldAlice?.bio == currentAlice?.bio)
        #expect(oldAlice?.card?.shortBio == currentAlice?.card?.shortBio)

        let currentMetrics = try current.previewRows(table: "entity_metrics")
        let directMonths = try #require(currentMetrics.first {
            $0.values["entity_id"] == "p_alice"
        }?.values["active_1on1_months"].flatMap(Double.init))
        let directScore = ((0.45 * log1p(directMonths) + 0.35 * 0.95) * 10_000).rounded(.toNearestOrEven) / 10_000
        #expect(try old.loadAskPeople().first { $0.id == "p_alice" }?.closenessScore == directScore)
        #expect(try current.loadAskPeople().first { $0.id == "p_alice" }?.closenessScore == 2.8)
        let legacyMetrics = try old.previewRows(table: "entity_metrics")
        #expect(legacyMetrics.first?.columns.contains("active_1on1_months") == true)
        #expect(legacyMetrics.first?.columns.contains("closeness_score") == false)
        #expect(legacyMetrics.first?.columns.contains("last_direct_ym") == false)
        let legacyCards = try old.previewRows(table: "person_cards")
        #expect(legacyCards.first?.columns.contains("short_bio") == true)
        #expect(legacyCards.first?.columns.contains("compact_card_md") == false)
    }

    @Test func richQueriesGracefullyReturnEmptyWhenOptionalSchemaV2TablesAreMissing() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("test-empty-schema-\(UUID().uuidString).db")
        defer { try? FileManager.default.removeItem(at: tmp) }

        var db: OpaquePointer?
        #expect(sqlite3_open(tmp.path, &db) == SQLITE_OK)
        let ddl = """
        CREATE TABLE entities(id TEXT PRIMARY KEY, type TEXT, preferred_name TEXT, status TEXT, note TEXT);
        INSERT INTO entities VALUES ('p1', 'PERSON', 'Elena', 'named', '');
        """
        #expect(sqlite3_exec(db, ddl, nil, nil, nil) == SQLITE_OK)
        sqlite3_close(db)

        let reader = try LocalGraphV2Reader(fileURL: tmp)
        let people = reader.loadPeopleSummaries()
        #expect(people.count == 1)
        #expect(people[0].id == "p1")
        #expect(people[0].name == "Elena")
        #expect(people[0].card == nil)
        #expect(people[0].relationshipCount == 0)

        #expect(reader.loadRelationships(forEntityID: "p1").isEmpty)
        #expect(reader.loadEpisodes().isEmpty)
        #expect(reader.loadPlaces().isEmpty)
        #expect(reader.loadManifestSummary().isEmpty)
    }

    @Test func loadManifestSummaryReadsRow1AndIgnoresRow2ProvenanceCode() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("test-manifest-row1-\(UUID().uuidString).db")
        defer { try? FileManager.default.removeItem(at: tmp) }

        var db: OpaquePointer?
        #expect(sqlite3_open(tmp.path, &db) == SQLITE_OK)
        defer { if let db { sqlite3_close(db) } }

        let sql = """
        CREATE TABLE graph_manifest(id INTEGER PRIMARY KEY, manifest_json TEXT);
        INSERT INTO graph_manifest(id, manifest_json) VALUES
            (1, '{"corpus_end_date":"2026-10-31","owner_id":"p_owner","published_at":"2026-11-01T00:00:00Z","schema_version":2}'),
            (2, '{"verification_code":"tl_gv1.test"}');
        """
        #expect(sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK)
        sqlite3_close(db)
        db = nil

        let reader = try LocalGraphV2Reader(fileURL: tmp)
        let manifest = reader.loadManifestSummary()
        #expect(manifest["schema_version"] == "2")
        #expect(manifest["owner_id"] == "p_owner")
        #expect(manifest["corpus_end_date"] == "2026-10-31")
        #expect(manifest["published_at"] == "2026-11-01T00:00:00Z")
        #expect(manifest["verification_code"] == nil)
    }

    @Test func directEventsKeepStatedDatesAndDoNotInferOwnerAttendance() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("test-events-\(UUID().uuidString).db")
        defer { try? FileManager.default.removeItem(at: tmp) }
        var db: OpaquePointer?
        #expect(sqlite3_open(tmp.path, &db) == SQLITE_OK)
        let ddl = """
        CREATE TABLE entities(id TEXT PRIMARY KEY, type TEXT, preferred_name TEXT, identity_kind TEXT);
        CREATE TABLE edges_with_status(subject_entity_id TEXT, object_entity_id TEXT, predicate TEXT, status TEXT,
          event_date TEXT, first_seen TEXT, is_stale_plan INTEGER);
        INSERT INTO entities VALUES ('me', 'PERSON', NULL, 'owner'), ('other', 'PERSON', 'Other Person', 'contact'),
            ('friend', 'PERSON', 'Fixture Guest', 'contact'), ('hall', 'PLACE', 'Town Hall', 'shared'),
            ('studio', 'PLACE', 'Red Studio', 'shared'), ('event-a', 'EVENT', 'Studio visit', 'shared'),
            ('event-b', 'EVENT', 'Market', 'shared'), ('event-c', 'EVENT', 'Rehearsal', 'shared'),
            ('event-d', 'EVENT', 'Exhibition', 'shared'), ('event-e', 'EVENT', 'Folk concert', 'shared'),
            ('event-f', 'EVENT', 'Gallery visit', 'shared');
        INSERT INTO edges_with_status VALUES
            ('me', 'event-a', 'attended', 'active', '2026-04', '2026-04-15', 0),
            ('me', 'event-b', 'attended', 'active', NULL, '2026-04-15', 0),
            ('me', 'event-c', 'attended', 'planned', '2026-04-16', '2026-04-15', 0),
            ('me', 'event-d', 'attended', 'planned', '2026-04-16', '2026-04-15', 1),
            ('other', 'event-e', 'attended', 'active', '2026-04-16', '2026-04-15', 0),
            ('friend', 'event-a', 'attended', 'active', NULL, '2026-04-15', 0),
            ('other', 'event-a', 'attended', 'active', '2026-05-05', '2026-05-01', 0),
            ('event-a', 'hall', 'event_location', 'active', '2026-05-05', '2026-05-01', 0),
            ('event-a', 'studio', 'event_location', 'active', '2026-04', '2026-04-15', 0),
            ('other', 'event-b', 'attended', 'active', '2026-05-05', '2026-05-01', 0),
            ('other', 'event-c', 'attended', 'active', '2026-05-05', '2026-05-01', 0),
            ('me', 'event-f', 'attended', 'active', '2026-04-02', '2026-04-15', 0),
            ('me', 'event-f', 'attended', 'active', '2026-04-06', '2026-04-15', 0);
        """
        #expect(sqlite3_exec(db, ddl, nil, nil, nil) == SQLITE_OK)
        sqlite3_close(db)

        let reader = try LocalGraphV2Reader(fileURL: tmp)
        let records = Dictionary(uniqueKeysWithValues: try reader.loadAskEvents().map { ($0.id, $0) })
        #expect(records["event-a"]?.date == "2026-04")
        #expect(records["event-a"]?.ownerAttended == true)
        #expect(records["event-a"]?.placeNames == ["Red Studio"])
        let participants = try #require(records["event-a"]?.participantReferences)
        #expect(participants.map(\.entityID) == ["friend", "other"])
        #expect(participants.map(\.date) == [nil, "2026-05-05"])
        #expect(records["event-b"]?.date == nil)
        #expect(records["event-c"]?.status == "planned")
        #expect(records["event-c"]?.date == "2026-04-16")
        #expect(records["event-c"]?.ownerAttended == false)
        #expect(records["event-c"]?.participantReferences.first?.status == "confirmed")
        #expect(records["event-c"]?.participantReferences.first?.date == "2026-05-05")
        #expect(records["event-d"]?.status == "stale_plan")
        #expect(records["event-e"]?.ownerAttended == false)
        #expect(records["event-f"]?.date == nil)
    }

    @Test func validateCompatibilityAcceptsSchemaV2WithoutSidecarsAndRejectsCorruptOrV3() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("tl-compat-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        // 1. Valid Schema v2 graph.db passes immutable validation without leaving -wal/-shm sidecars.
        let validURL = dir.appendingPathComponent("valid-v2.db")
        try makeFullSchemaV2Database().write(to: validURL)
        try LocalGraphV2Reader.validateCompatibility(at: validURL)
        #expect(!FileManager.default.fileExists(atPath: validURL.path + "-wal"))
        #expect(!FileManager.default.fileExists(atPath: validURL.path + "-shm"))

        // 2. Corrupt non-SQLite bytes fail validation cleanly.
        let corruptURL = dir.appendingPathComponent("corrupt.db")
        try Data("not a sqlite database file at all".utf8).write(to: corruptURL)
        #expect {
            try LocalGraphV2Reader.validateCompatibility(at: corruptURL)
        } throws: { error in
            if case LocalGraphV2Error.invalidSQLiteHeader = error { return true }
            if case LocalGraphV2Error.integrityCheckFailed = error { return true }
            return false
        }

        // 3. Future Schema v3 major version is rejected before promotion.
        let v3URL = dir.appendingPathComponent("future-v3.db")
        var db: OpaquePointer?
        #expect(sqlite3_open(v3URL.path, &db) == SQLITE_OK)
        let ddl = """
        CREATE TABLE entities(id TEXT PRIMARY KEY, type TEXT, preferred_name TEXT);
        CREATE TABLE schema_meta(key TEXT PRIMARY KEY, value TEXT);
        INSERT INTO schema_meta VALUES ('schema_version', '3.0');
        """
        #expect(sqlite3_exec(db, ddl, nil, nil, nil) == SQLITE_OK)
        sqlite3_close(db)

        #expect {
            try LocalGraphV2Reader.validateCompatibility(at: v3URL)
        } throws: { error in
            if case LocalGraphV2Error.unsupportedSchemaVersion(let found) = error {
                return found == "3.0"
            }
            return false
        }

        // 4. Explicit close() is idempotent and releases cleanly.
        let reader = try LocalGraphV2Reader(fileURL: validURL)
        reader.close()
        reader.close()
    }

    /// Installing a build closes the graph on the main thread while something else may still be reading it.
    @Test func closingWaitsForAReadInProgressAndLaterReadsFindTheDatabaseClosed() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("tl-close-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("graph.db")
        try makeFullSchemaV2Database().write(to: url)
        let reader = try LocalGraphV2Reader(fileURL: url)

        let closed = DispatchSemaphore(value: 0)
        let tables = try reader.whileOpen { () throws -> [String] in
            Thread.detachNewThread {
                reader.close()
                closed.signal()
            }
            #expect(closed.wait(timeout: .now() + 0.2) == .timedOut, "the close waits for this read")
            return try reader.tableNames()
        }
        #expect(!tables.isEmpty)
        #expect(closed.wait(timeout: .now() + 5) == .success)
        #expect(throws: LocalGraphV2Error.self) { try reader.whileOpen { try reader.tableNames() } }

        // Readers and a close at any moment: every read either works or finds the database closed.
        for _ in 0..<20 {
            let racing = try LocalGraphV2Reader(fileURL: url)
            DispatchQueue.concurrentPerform(iterations: 6) { index in
                if index == 3 { racing.close() } else { _ = racing.whileOpen { try? racing.tableNames() } }
            }
        }
    }
}
