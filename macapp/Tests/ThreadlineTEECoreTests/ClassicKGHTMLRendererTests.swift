// ClassicKGHTMLRendererTests.swift — Tests for LocalGraphV2Reader.loadClassicKGJSON
// and ClassicKGHTMLRenderer (graph.html + profiles.html) including Schema v2 export,
// Schema v1 degradation + PageRank fallback, CSP header, and XSS/script-breakout escaping.
import Foundation
import SQLite3
import Testing
@testable import ThreadlineTEECore

struct ClassicKGHTMLRendererTests {
    private func makeRichSchemaV2Database() throws -> Data {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("test-classic-kg-v2-\(UUID().uuidString).db")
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
            entity_id TEXT PRIMARY KEY,
            is_global INTEGER NOT NULL DEFAULT 1,
            pagerank REAL NOT NULL DEFAULT 0.0
        );
        CREATE TABLE person_cards(
            entity_id TEXT PRIMARY KEY,
            preferred_name TEXT NOT NULL,
            identity_kind TEXT NOT NULL DEFAULT 'local',
            is_global INTEGER NOT NULL DEFAULT 1,
            short_bio TEXT,
            birthday_mmdd TEXT,
            allergies_json TEXT,
            diet_json TEXT,
            current_city TEXT,
            current_work TEXT,
            current_school TEXT,
            current_partner TEXT,
            current_partner_status TEXT,
            is_unresolved_handle INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE entity_bios(
            entity_id TEXT PRIMARY KEY,
            long_description TEXT NOT NULL,
            milestones_json TEXT NOT NULL DEFAULT '[]'
        );
        """
        #expect(sqlite3_exec(db, ddl, nil, nil, nil) == SQLITE_OK)

        let seed = """
        INSERT INTO entities VALUES
            ('p_owner', 'PERSON', 'Sam', 'named', 'owner', 1, ''),
            ('p_maya', 'PERSON', 'Maya </script><script>alert(1)</script>', 'named', 'contact', 1, ''),
            ('p_ben', 'PERSON', 'Ben <!-- evil', 'named', 'contact', 1, ''),
            ('p_carol', 'PERSON', 'Carol', 'named', 'contact', 1, ''),
            ('p_suppressed', 'PERSON', 'Noise Bot', 'suppressed', 'local', 0, ''),
            ('pl_ny', 'PLACE', 'New York', 'named', 'global', 1, 'Major metro area'),
            ('org_acme', 'ORG', 'Acme Studio', 'named', 'global', 1, 'Design studio'),
            ('sch_nyu', 'SCHOOL', 'NYU', 'named', 'global', 1, 'University in New York'),
            ('grp_run', 'GROUP', 'Chelsea Run Club', 'named', 'global', 1, 'Weekend running group'),
            ('ev_dinner', 'EVENT', 'Pancake Breakfast', 'named', 'shared', 1, 'Celebrated four demos'),
            ('act_climb', 'ACTIVITY', 'Bouldering', 'named', 'shared', 1, ''),
            ('it_mug', 'ITEM', 'Pottery Mug', 'named', 'shared', 1, 'Four-finger ceramic mug');

        INSERT INTO entity_names VALUES
            ('p_maya', 'Maya'),
            ('p_maya', 'Maya L.'),
            ('pl_ny', 'NYC');

        INSERT INTO entity_metrics VALUES
            ('p_maya', 1, 0.38),
            ('p_ben', 1, 0.25);

        INSERT INTO entity_bios VALUES
            ('p_maya', 'Who: Close friend and product designer.\nLately: Signed her first customer after four demos.\u{2028}Line two\u{2029}end.',
             '[{"kind":"chapter","period":"Mar-Sep 2024","title":"Studio Launch </script>","summary":"Built the prototype and landed two advisors.\\n\\nShipped the first beta in August."},{"kind":"chapter","period":"Oct 2024-Mar 2025","title":"First Customers","summary":"Hosted weekly demos and grew the waitlist."},{"kind":"chapter","period":"Apr 2025","title":"Empty Chapter","summary":"   "},{"date_label":"2024-06","source_ym":"2024-06","text":"Non-chapter dated item.","year":2024}]'),
            ('org_acme', 'Independent design studio in Manhattan.', '[]');

        INSERT INTO person_cards VALUES
            ('p_maya', 'Maya </script><script>alert(1)</script>', 'contact', 1,
             'Designer in New York <img src=x onerror=alert(1)>', '04-12', '["peanuts"]', '["vegetarian"]',
             'New York', 'Acme Studio', 'NYU', NULL, NULL, 0),
            ('p_ben', 'Ben <!-- evil', 'contact', 1,
             'Brother and baseball fan.', NULL, NULL, NULL,
             'New York', NULL, NULL, NULL, NULL, 0);

        INSERT INTO edges_with_status VALUES
            ('p_owner', 'Sam', 'friend_of', NULL, NULL, 'p_maya', 'Maya', NULL, '2022-03-01', '2026-10-01', 35, 120, 'active', '2022-03-01', NULL, 'supported', 0),
            ('p_ben', 'Ben', 'family_of', 'brother', 'brother', 'p_owner', 'Sam', NULL, '2018-01-01', '2026-09-01', 20, 80, 'active', '2018-01-01', NULL, 'supported', 0),
            ('p_maya', 'Maya', 'lives_in', NULL, NULL, 'pl_ny', 'New York', NULL, '2023-01-01', '2026-10-01', 12, 24, 'active', '2023-01-01', NULL, 'supported', 0),
            ('p_ben', 'Ben', 'lives_in', NULL, NULL, 'pl_ny', 'New York', NULL, '2023-02-01', '2026-10-01', 6, 12, 'active', '2023-02-01', NULL, 'supported', 0),
            ('p_carol', 'Carol', 'lives_in', NULL, NULL, 'pl_ny', 'New York', NULL, '2024-01-01', '2026-10-01', 5, 10, 'active', '2024-01-01', NULL, 'supported', 0),
            ('p_carol', 'Carol', 'does_activity', NULL, NULL, 'act_climb', 'Bouldering', NULL, '2025-02-01', '2026-08-01', 4, 6, 'active', '2025-02-01', NULL, 'supported', 0),
            ('p_maya', 'Maya', 'works_at', 'Lead Designer', NULL, 'org_acme', 'Acme Studio', NULL, '2024-02-01', '2026-10-01', 9, 18, 'active', '2024-02-01', NULL, 'supported', 0),
            ('p_maya', 'Maya', 'studied_at', NULL, NULL, 'sch_nyu', 'NYU', NULL, '2016-09-01', '2020-05-01', 4, 6, 'ended', '2016-09-01', '2020-05-01', 'explicit ending', 0),
            ('p_maya', 'Maya', 'member_of', NULL, NULL, 'grp_run', 'Chelsea Run Club', NULL, '2025-04-01', '2026-09-01', 5, 10, 'active', '2025-04-01', NULL, 'supported', 0),
            ('p_owner', 'Sam', 'attended', NULL, NULL, 'ev_dinner', 'Pancake Breakfast', '2026-10-12', '2026-10-12', '2026-10-12', 4, 8, 'active', '2026-10-12', NULL, 'supported', 0),
            ('p_maya', 'Maya', 'attended', NULL, NULL, 'ev_dinner', 'Pancake Breakfast', '2026-10-12', '2026-10-12', '2026-10-12', 4, 8, 'active', '2026-10-12', NULL, 'supported', 0),
            ('ev_dinner', 'Pancake Breakfast', 'event_location', NULL, NULL, 'pl_ny', 'New York', '2026-10-12', '2026-10-12', '2026-10-12', 2, 4, 'active', '2026-10-12', NULL, 'supported', 0),
            ('p_maya', 'Maya', 'does_activity', NULL, NULL, 'act_climb', 'Bouldering', NULL, '2025-01-01', '2026-08-01', 3, 5, 'active', '2025-01-01', NULL, 'supported', 0),
            ('p_maya', 'Maya', 'owns', NULL, NULL, 'it_mug', 'Pottery Mug', NULL, '2026-05-01', '2026-05-01', 2, 3, 'active', '2026-05-01', NULL, 'supported', 0);

        INSERT INTO rel_summaries VALUES
            ('rs_1', 'p_owner', 'p_maya', '2026-10', 'msum_thread', 'Celebrated signing her first customer with pancakes </script>.'),
            ('rs_4', 'p_owner', 'p_maya', '2025-04', 'msum_thread', 'Reviewed early wireframes over coffee.'),
            ('rs_2', 'p_owner', 'p_owner', '2026', 'ysum_ego', 'Busy year investing and catching up with close friends in New York.'),
            ('rs_3', 'p_owner', 'p_owner', '2026-10', 'msum_ego', 'October highlights with Maya and Ben.');

        INSERT INTO graph_manifest VALUES
            (1, '{"owner_id":"p_owner","schema_version":2}');
        """
        #expect(sqlite3_exec(db, seed, nil, nil, nil) == SQLITE_OK)
        sqlite3_close(db)
        db = nil
        return try Data(contentsOf: tmp)
    }

    @Test func loadClassicKGJSONExportsAllEntityTypesEdgesBiosCardsAndSummaries() throws {
        let bytes = try makeRichSchemaV2Database()
        let reader = try LocalGraphV2Reader(decryptedBytes: bytes)
        let jsonData = try reader.loadClassicKGJSON()

        let root = try #require((try JSONSerialization.jsonObject(with: jsonData)) as? [String: Any])
        let entities = try #require(root["entities"] as? [[String: Any]])
        let edges = try #require(root["edges"] as? [[String: Any]])

        // All 8 entity types exported; suppressed row filtered out.
        let exportedTypes = Set(entities.compactMap { $0["type"] as? String })
        #expect(exportedTypes == Set(["PERSON", "PLACE", "ORG", "SCHOOL", "GROUP", "EVENT", "ACTIVITY", "ITEM"]))
        #expect(!entities.contains { ($0["id"] as? String) == "p_suppressed" })
        #expect(edges.count == 14)

        // Verify Maya enrichment (aliases, bios, card birthday/allergies/diet + derived edge fields, summaries).
        let maya = try #require(entities.first { ($0["id"] as? String) == "p_maya" })
        #expect(maya["identity"] as? String == "contact")
        #expect(maya["kind"] as? String == "key")
        #expect((maya["pagerank"] as? Double ?? 0) > 0.3)
        #expect((maya["names"] as? [String])?.contains("Maya L.") == true)
        #expect((maya["description"] as? String)?.contains("Designer in New York") == true)
        #expect((maya["long_description"] as? String)?.contains("Signed her first customer") == true)

        let mayaCard = try #require(maya["card"] as? [String: Any])
        #expect(mayaCard["birthday"] as? String == "04-12")
        #expect(mayaCard["allergies"] as? [String] == ["peanuts"])
        #expect(mayaCard["diet"] as? [String] == ["vegetarian"])
        let mayaFields = try #require(mayaCard["fields"] as? [[String: Any]])
        let fieldLabels = mayaFields.compactMap { $0["label"] as? String }
        #expect(fieldLabels.contains("Lives in"))
        #expect(fieldLabels.contains("Works at"))
        #expect(fieldLabels.contains("Studied at"))
        #expect(fieldLabels.contains("Groups"))

        let mayaSums = try #require(maya["summaries"] as? [[String: Any]])
        #expect(mayaSums.count == 2)
        #expect(mayaSums[0]["period"] as? String == "2026-10")
        #expect(mayaSums[0]["kind"] as? String == "month")
        #expect(mayaSums[1]["period"] as? String == "2025-04")

        // Verify Full history chapters are exported from entity_bios.milestones_json (chapters with non-empty summary only).
        let mayaChapters = try #require(maya["full_history"] as? [[String: Any]])
        #expect(mayaChapters.count == 2)
        #expect(mayaChapters[0]["period"] as? String == "Mar-Sep 2024")
        #expect(mayaChapters[0]["title"] as? String == "Studio Launch </script>")
        #expect((mayaChapters[0]["summary"] as? String)?.contains("Built the prototype") == true)
        #expect(mayaChapters[1]["period"] as? String == "Oct 2024-Mar 2025")
        #expect(mayaChapters[1]["title"] as? String == "First Customers")

        // Verify owner summary loops (both year + month attached to owner).
        let owner = try #require(entities.first { ($0["id"] as? String) == "p_owner" })
        #expect(owner["identity"] as? String == "owner")
        let ownerSums = try #require(owner["summaries"] as? [[String: Any]])
        #expect(ownerSums.count == 2)
        #expect(ownerSums.contains { ($0["kind"] as? String) == "year" && ($0["period"] as? String) == "2026" })
        #expect(ownerSums.contains { ($0["kind"] as? String) == "month" && ($0["period"] as? String) == "2026-10" })

        // Verify event card derives Where field from event_location.
        let dinner = try #require(entities.first { ($0["id"] as? String) == "ev_dinner" })
        let dinnerFields = try #require((dinner["card"] as? [String: Any])?["fields"] as? [[String: Any]])
        #expect(dinnerFields.first?["label"] as? String == "Where")
    }

    @Test func loadClassicKGJSONDegradesCleanlyOnSchemaV1AndComputesPageRankFallback() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("test-classic-kg-v1-\(UUID().uuidString).db")
        defer { try? FileManager.default.removeItem(at: tmp) }

        var db: OpaquePointer?
        #expect(sqlite3_open(tmp.path, &db) == SQLITE_OK)
        let sql = """
        CREATE TABLE entities(id TEXT PRIMARY KEY, type TEXT, preferred_name TEXT, status TEXT, note TEXT);
        CREATE TABLE edges_with_status(subject_entity_id TEXT, object_entity_id TEXT, predicate TEXT, status TEXT, first_seen TEXT, seen_count INTEGER);
        INSERT INTO entities VALUES
            ('owner', 'PERSON', 'owner', 'named', ''),
            ('p1', 'PERSON', 'Nora', 'named', 'Pottery enthusiast\nLikes four-finger mugs'),
            ('pl1', 'PLACE', 'Lisbon', 'named', 'Coastal city');
        INSERT INTO edges_with_status VALUES
            ('owner', 'p1', 'friend_of', 'active', '2024-01-10', 25),
            ('p1', 'pl1', 'lives_in', 'active', '2024-06-01', 4);
        """
        #expect(sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK)
        sqlite3_close(db)

        let reader = try LocalGraphV2Reader(fileURL: tmp)
        let data = try reader.loadClassicKGJSON(ownerNameHint: "Sam")
        let root = try #require((try JSONSerialization.jsonObject(with: data)) as? [String: Any])
        let entities = try #require(root["entities"] as? [[String: Any]])
        #expect(entities.count == 3)

        let owner = try #require(entities.first { ($0["id"] as? String) == "owner" })
        #expect(owner["name"] as? String == "Sam")
        #expect(owner["identity"] as? String == "owner")
        #expect((owner["pagerank"] as? Double ?? 0) > 0)

        let nora = try #require(entities.first { ($0["id"] as? String) == "p1" })
        #expect(nora["description"] as? String == "Pottery enthusiast")
        #expect(nora["long_description"] as? String == "Likes four-finger mugs")
        #expect((nora["pagerank"] as? Double ?? 0) > 0)
    }

    /// A group chat is a node with its monthly summaries and, unless people talk about it by name, no edges: its card is on the Profiles page all the same.
    @Test func aGroupChatWithoutEdgesHasACardWithItsMonths() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).db")
        try makeRichSchemaV2Database().write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        var db: OpaquePointer?
        #expect(sqlite3_open(url.path, &db) == SQLITE_OK)
        #expect(sqlite3_exec(db, """
        INSERT INTO entities(id, type, preferred_name, status, identity_kind, is_global, note) VALUES
            ('g_chat', 'GROUP', 'Maya Lin and Ben Ortiz', 'named', 'shared', 1, 'Group chat with Maya Lin and Ben Ortiz. 2 months with a summary, 2026-09 to 2026-10.'),
            ('g_empty', 'GROUP', 'A group nobody wrote about', 'named', 'shared', 1, 'Only a line.');
        INSERT INTO rel_summaries(id, subject_entity_id, object_entity_id, period, source, summary) VALUES
            ('rs_g1', 'p_owner', 'g_chat', '2026-09', 'msum_group', 'They planned the lake weekend.'),
            ('rs_g2', 'p_owner', 'g_chat', '2026-10', 'msum_group', 'They shared the photos.');
        """, nil, nil, nil) == SQLITE_OK)
        sqlite3_close(db)

        let json = try LocalGraphV2Reader(decryptedBytes: Data(contentsOf: url)).loadClassicKGJSON()
        let html = String(decoding: try #require(ClassicKGHTMLRenderer.renderProfilesHTML(fromJSONData: json)), as: UTF8.self)
        #expect(html.contains("Maya Lin and Ben Ortiz") && html.contains("They planned the lake weekend.") && html.contains("They shared the photos."))
        #expect(html.contains("Months in this chat") && html.contains("Months with you"))
        #expect(!html.contains("A group nobody wrote about"))
        #expect(ClassicKGHTMLRenderer.renderGraphHTML(fromJSONData: json) != nil)
    }

    @Test func renderGraphHTMLAndProfilesHTMLHaveStrictCSPAndZeroScriptBreakout() throws {
        let bytes = try makeRichSchemaV2Database()
        let reader = try LocalGraphV2Reader(decryptedBytes: bytes)
        let jsonData = try reader.loadClassicKGJSON()

        let hostileTitle = "Graph </title><script>alert(1)</script> & __DATA__"
        let graphData = try #require(ClassicKGHTMLRenderer.renderGraphHTML(fromJSONData: jsonData, title: hostileTitle))
        let graphHTML = try #require(String(data: graphData, encoding: .utf8))

        // Exact CSP right after doctype.
        #expect(graphHTML.hasPrefix("<!doctype html>" + ClassicKGHTMLRenderer.contentSecurityPolicyMetaTag))

        // Title is HTML-escaped.
        #expect(!graphHTML.contains("</title><script>alert(1)</script>"))
        #expect(graphHTML.contains("&lt;/title&gt;&lt;script&gt;alert(1)&lt;/script&gt;"))

        // Exactly TWO real closing </script> tags in the entire HTML: the JSON data block and the page script (no script breakout from adversarial
        // entity names/summaries). The data block holds no "<" at all (each is \u003c), and parses back to the same names.
        let closingScriptParts = graphHTML.components(separatedBy: "</script>")
        #expect(closingScriptParts.count == 3, "Found unexpected </script> breakout inside rendered graph HTML")
        #expect(graphHTML.contains("\\u003c/script>"))
        let blockOpen = try #require(graphHTML.range(of: "<script type=\"application/json\" id=\"kg\">"))
        let blockClose = try #require(graphHTML.range(of: "</script>", range: blockOpen.upperBound..<graphHTML.endIndex))
        let dataBlock = String(graphHTML[blockOpen.upperBound..<blockClose.lowerBound])
        #expect(!dataBlock.contains("<"))
        let blockRoot = try #require((try JSONSerialization.jsonObject(with: Data(dataBlock.utf8))) as? [String: Any])
        let blockNames = (blockRoot["entities"] as? [[String: Any]] ?? []).compactMap { $0["name"] as? String }
        #expect(blockNames.contains("Maya </script><script>alert(1)</script>"))
        #expect(blockNames.contains("Ben <!-- evil"))
        #expect(graphHTML.contains("const DATA=JSON.parse(document.getElementById('kg').textContent)"))

        // Zero unescaped HTML comments or raw JS line separators U+2028 / U+2029.
        #expect(!graphHTML.contains("<!--"))
        #expect(graphHTML.contains("\\u003c!--"))
        #expect(!graphHTML.contains("\u{2028}"))
        #expect(!graphHTML.contains("\u{2029}"))
        #expect(graphHTML.contains("\\u2028"))
        #expect(graphHTML.contains("\\u2029"))

        // All interactive graphview.py controls & entity types are present.
        for marker in [
            "placeholder=\"Find a name\"",
            "id=\"legend\"",
            "id=\"labels\"",
            "id=\"rest\"",
            "← Back to overview",
            "All connections as a table",
            "Acme Studio",
            "Pancake Breakfast",
            "Chelsea Run Club",
            "Bouldering",
            "Pottery Mug",
        ] {
            #expect(graphHTML.contains(marker), "Missing classic graph marker: \(marker)")
        }

        // Verify Full history chapters render in Graph side panel JS and year dividers appear for summaries.
        #expect(graphHTML.contains("details class=\"fullhist\" open"))
        #expect(graphHTML.contains("Full history"))
        #expect(graphHTML.contains("class=\"sumyr\""))

        // Profiles HTML rendering + XSS escaping + safe graphLink validation.
        let profilesData = try #require(ClassicKGHTMLRenderer.renderProfilesHTML(
            fromJSONData: jsonData,
            title: "Profiles <script>",
            graphLink: "classic-graph.html"
        ))
        let profilesHTML = try #require(String(data: profilesData, encoding: .utf8))
        #expect(profilesHTML.hasPrefix("<!doctype html>" + ClassicKGHTMLRenderer.contentSecurityPolicyMetaTag))
        #expect(profilesHTML.contains("href=\"classic-graph.html\">open the graph</a>"))
        #expect(profilesHTML.contains("Copy card"))
        let cardOpen = try #require(profilesHTML.range(of: ".card{"))
        let cardClose = try #require(profilesHTML.range(of: "}", range: cardOpen.upperBound..<profilesHTML.endIndex))
        #expect(profilesHTML[cardOpen.upperBound..<cardClose.lowerBound].contains("content-visibility:auto"), "cards off screen are not laid out until scrolled to")
        #expect(profilesHTML.contains("<dt>Birthday</dt><dd>April 12</dd>"))
        #expect(profilesHTML.contains("<dt>Allergies</dt><dd>peanuts"))
        #expect(profilesHTML.contains("<dt>Diet</dt><dd>vegetarian"))
        #expect(profilesHTML.contains("Months with you"))
        #expect(profilesHTML.contains("<div class=\"sumyr\">2026"))
        #expect(profilesHTML.contains("<div class=\"sumyr\">2025"))
        #expect(profilesHTML.contains("2026 · the year"))
        #expect(profilesHTML.contains("<details class=\"fold bio\"><summary><span>Full biography</span></summary>") && !profilesHTML.contains("Full history"))
        #expect(!profilesHTML.contains(" open>"), "everything under a card starts folded")
        #expect(profilesHTML.contains("<p class=\"fhtitle\"><span class=\"fhperiod\">(Mar-Sep 2024)</span> Studio Launch &lt;/script&gt;</p>"), "the dates on the title's line")
        #expect(profilesHTML.contains("<p class=\"fhbody\">Shipped the first beta in August.</p>"))
        #expect(!profilesHTML.contains("Empty Chapter"))
        #expect(!profilesHTML.contains("Non-chapter dated item."))
        #expect(profilesHTML.contains("data-people=\"3\" data-hubkind=\"place\""))
        #expect(profilesHTML.contains("Place · 3 people"))
        #expect(profilesHTML.contains("data-people=\"2\" data-hubkind=\"activity\""))
        #expect(profilesHTML.contains("groups-mode"))
        #expect(profilesHTML.contains("Places, activities, schools, organizations, and groups ranked by distinct people connected."))
        #expect(!profilesHTML.contains("<script>alert(1)</script>"))
        #expect(!profilesHTML.contains("<img src=x onerror=alert(1)>"))

        // Unsafe graphLink schemes (javascript:, https:, //) are stripped.
        let unsafeLinkData = try #require(ClassicKGHTMLRenderer.renderProfilesHTML(
            fromJSONData: jsonData,
            title: "Profiles",
            graphLink: "javascript:alert(1)"
        ))
        let unsafeLinkHTML = try #require(String(data: unsafeLinkData, encoding: .utf8))
        #expect(!unsafeLinkHTML.contains("javascript:"))
        #expect(!unsafeLinkHTML.contains("open the graph"))
    }

    /// Folded parts wait in the page as comments, so words that look like the end of one, or like markup, must not get out.
    @Test func foldedWordsCannotEndTheirFold() throws {
        let hostile = ["--> <script>alert(1)</script>", "--!><img src=x>", "ends with --", "<!-- opens", "-->"]
        let entity: [String: Any] = [
            "id": "p\" onfocus=\"x", "name": "Lou", "type": "PERSON", "identity": "contact", "description": "Short.",
            "long_description": hostile.joined(separator: "\n"), "names": hostile, "card": ["diet": hostile],
            "summaries": hostile.enumerated().map { ["period": "2025-0\($0.offset + 1)", "kind": "month", "text": $0.element] },
            "full_history": hostile.map { ["period": $0, "title": $0, "summary": $0] },
        ]
        let data = try JSONSerialization.data(withJSONObject: ["entities": [entity], "edges": []])
        let html = String(decoding: try #require(ClassicKGHTMLRenderer.renderProfilesHTML(fromJSONData: data)), as: UTF8.self)
        let body = try #require(html.range(of: "</main>").map { String(html[..<$0.lowerBound]) })
        let folds = body.components(separatedBy: "<details class=\"fold ").dropFirst()
        #expect(folds.count == 3, "the biography with its chapters, the months and the details")
        #expect(body.components(separatedBy: "<!--").count == folds.count + 1 && body.components(separatedBy: "-->").count == folds.count + 1)
        #expect(folds.allSatisfy { $0.contains("--></details>") }, "each comment ends where its fold does")
        #expect(!body.contains("--!>") && !body.contains("<img") && !body.contains("<script") && !body.contains("\" onfocus=\""))
        for word in hostile { #expect(body.contains(ClassicKGHTMLRenderer.escapeHTML(word)), "\(word)") }
    }

    /// To Swift a quote with a combining accent after it is one character, and not a quote. To the page it is a quote and an accent.
    @Test func anAccentAfterAMarkDoesNotHideItFromTheEscaping() throws {
        let accent = "\u{301}"
        #expect(ClassicKGHTMLRenderer.escapeHTML("\"\(accent) <\(accent) >\(accent) &\(accent) '\(accent)")
            == "&quot;\(accent) &lt;\(accent) &gt;\(accent) &amp;\(accent) &#39;\(accent)")
        for whole in ["Zoe\u{308} & Jose\u{301}", "👩‍👩‍👧 🇵🇹 <3", "a\r\nb"] {
            let back = ClassicKGHTMLRenderer.escapeHTML(whole).replacingOccurrences(of: "&amp;", with: "&").replacingOccurrences(of: "&lt;", with: "<")
            #expect(Array(back.unicodeScalars) == Array(whole.unicodeScalars), "everything else is left as it was")
        }
        #expect(!ClassicKGHTMLRenderer.escapeForInlineScript("[\"<!--\(accent)\"]").unicodeScalars.starts(with: "[\"<!--".unicodeScalars))
        let block = try #require(ClassicKGHTMLRenderer.safeDataBlockJSON(["name": "<\(accent)b"]))
        #expect(!block.unicodeScalars.contains("<"))
        let read = try JSONSerialization.jsonObject(with: Data(block.utf8)) as? [String: String]
        #expect(read?["name"].map { Array($0.unicodeScalars) } == Array("<\(accent)b".unicodeScalars))

        let entity: [String: Any] = [
            "id": "p1", "name": "Lou\"\(accent) onfocus=\"x\"\(accent) tabindex=0", "type": "PERSON", "identity": "contact",
            "long_description": "--\(accent)>\(accent) <\(accent)img src=x>",
        ]
        let data = try JSONSerialization.data(withJSONObject: ["entities": [entity], "edges": []])
        let page = String(decoding: try #require(ClassicKGHTMLRenderer.renderProfilesHTML(fromJSONData: data)), as: UTF8.self)
        let scalars = String(String.UnicodeScalarView(page.unicodeScalars.filter { $0 != "\u{301}" }))
        #expect(scalars.contains("Lou&quot; onfocus=&quot;x&quot;") && !scalars.contains("Lou\"") && !scalars.contains("<img"))
    }

    @Test func renderGraphHTMLSupportsLegacyFactsKey() throws {
        let payload = """
        {"entities":[{"id":"owner","name":"You","type":"PERSON","identity":"owner"},{"id":"p1","name":"Lou","type":"PERSON","identity":"contact"}],"facts":[{"s":"owner","o":"p1","subject":"You","object":"Lou","predicate":"friend_of","status":"active","messages":5}]}
        """
        let htmlData = try #require(ClassicKGHTMLRenderer.renderGraphHTML(fromJSONData: Data(payload.utf8), title: "Legacy"))
        let html = try #require(String(data: htmlData, encoding: .utf8))
        #expect(html.contains("\"edges\":[{"))
        #expect(html.contains("Lou"))
    }
}
