// ClassicKGRenderIdentityTests.swift — the Graph and Profiles pages must keep their exact bytes when the renderer is made faster.
//
// The pages are rendered from an invented graph rich enough to reach every branch of the profile ties (outgoing, incoming, a self-edge,
// carded predicates, flags, ended and planned ties, dates, repeated ties, a long list that folds, several entity kinds) and the SHA-256 of
// what the renderer writes is pinned. The static page script and style are cut out before hashing (their text is not what these tests
// guard, and it changes on its own schedule): everything that comes from the graph, the title, the link and the page's frame is kept.
// The same graph is also used to check the edge index the profiles are built with, and the rank the pages carry.
import CryptoKit
import Foundation
import Testing
@testable import ThreadlineTEECore

struct ClassicKGRenderIdentityTests {
    // MARK: The invented graph

    private static func person(
        _ id: String, _ name: String, identity: String? = nil, kind: String? = nil, pagerank: Double? = nil,
        description: String = "", long: String = "", names: [String] = [], card: [String: Any]? = nil,
        lines: [String] = [], summaries: [[String: Any]] = [], served: Bool? = nil
    ) -> [String: Any] {
        var e: [String: Any] = ["id": id, "type": "PERSON", "name": name, "description": description]
        if let identity { e["identity"] = identity }
        if let kind { e["kind"] = kind }
        if let pagerank { e["pagerank"] = pagerank }
        if !long.isEmpty { e["long_description"] = long }
        if !names.isEmpty { e["names"] = names }
        if let card { e["card"] = card }
        if !lines.isEmpty { e["lines"] = lines }
        if !summaries.isEmpty { e["summaries"] = summaries }
        if let served { e["served"] = served }
        return e
    }

    private static func thing(_ id: String, _ type: String, _ name: String, description: String = "", pagerank: Double? = nil, served: Bool? = nil) -> [String: Any] {
        var e: [String: Any] = ["id": id, "type": type, "name": name, "description": description]
        if let pagerank { e["pagerank"] = pagerank }
        if let served { e["served"] = served }
        return e
    }

    private static func edge(
        _ s: String?, _ predicate: String, _ o: String?, from: String = "", to: String = "", status: String = "active",
        flags: [String] = [], endedBy: String = "", messages: Int = 0
    ) -> [String: Any] {
        var e: [String: Any] = ["predicate": predicate, "from": from, "to": to, "status": status, "flags": flags, "ended_by": endedBy, "messages": messages]
        if let s { e["s"] = s }
        if let o { e["o"] = o }
        return e
    }

    /// Eight friends of the owner, each with a different name and start, so the list under "Friends" is longer than the six shown.
    private static let friendNames = ["Ada Lund", "Bo Reyes", "Cy Dunn", "Di Ortiz", "Eli Park", "Fay Ross", "Gus Held", "Hal Vance"]

    static func inventedGraph() -> Data {
        var entities: [[String: Any]] = [
            person("owner", "Avery Morgan", identity: "owner", pagerank: 0.31, description: "The owner of this graph",
                   long: "Who: A designer in Lisbon\nLife: Moved twice\nWith Mara: Close since 2019\nFor Sunday: Dinner\nA plain line",
                   names: ["Avery", "avery  morgan", "A. Morgan"],
                   card: ["birthday": "03-14", "allergies": ["peanuts", "shellfish"], "diet": "vegetarian",
                          "fields": [
                            ["label": "Lives in", "items": [
                                ["name": "Lisbon", "status": "active", "since": "2021-05-02", "since_source": "stated"],
                                ["name": "Porto", "status": "ended", "until": "2020-09-30", "ended_by": "", "note": "not_shown"],
                                ["name": "Faro", "status": "ended", "until": "2018-01-01", "ended_by": "superseded"]]],
                            ["label": "Partner", "items": [
                                ["name": "Sol", "status": "planned"],
                                ["name": "Rui", "status": "active", "since": "2022-02-10", "unsure": true]]],
                            ["label": "Hobbies", "items": [["name": "Kilns", "status": "ended"]]],
                          ]],
                   lines: ["a note", "another note"],
                   summaries: [["period": "2026-01", "kind": "month", "text": "A quiet January."], ["period": "2025", "kind": "year", "text": "A year of moves."],
                               ["period": "2026-02", "kind": "month", "text": "   "]],
                   served: true),
            person("p_mara", "Mara Quinn", identity: "contact", pagerank: 0.12, description: "Ceramics studio owner",
                   long: "Together: Ten years of dinners\nRemember: Her allergy list\nPlain second line",
                   names: ["Mara", "Mara Q", "mara quinn"],
                   card: ["birthday_also": ["04-01", "04-02"], "fields": [["label": "Works at", "items": [["name": "Atelier Sol", "status": "active", "since": "2020-01-01", "since_source": "inferred"]]]]],
                   summaries: [["period": "2026-03", "kind": "month", "text": "Pottery weekend."]], served: false),
            person("p_jun", "June Okafor", kind: "key", description: "Climbing partner"),
            person("p_local", "Teo Brandt", kind: "local", description: "Met once at a wedding"),
            person("p_card", "Nia Cole", pagerank: 0.02, card: ["diet": ["vegan"]]),
            person("p_sums", "Ola Hart", pagerank: 0.01, summaries: [["period": "2024-06", "kind": "month", "text": "Moved flats."]]),
            person("p_island", "Isla Alone"),
            person("p_quiet", "Quin Stone", pagerank: 0.03, description: "Only a self tie"),
            thing("pl_lisbon", "PLACE", "Lisbon", description: "Coastal city", pagerank: 0.08, served: true),
            thing("pl_porto", "PLACE", "Porto", description: "Northern city"),
            thing("pl_nowhere", "PLACE", "Nowhere"),
            thing("org_atelier", "ORG", "Atelier Sol", description: "A ceramics studio"),
            thing("sch_uni", "SCHOOL", "Lisbon University", description: "Where Avery studied"),
            thing("grp_book", "GROUP", "Book club", description: "Meets monthly"),
            thing("ev_dinner", "EVENT", "Birthday dinner", description: "Mara's birthday"),
            thing("ev_trip", "EVENT", "Trip north"),
            thing("ev_quiet", "EVENT", "Unnoticed event"),
            thing("act_climb", "ACTIVITY", "Climbing", description: "Wall on Tuesdays"),
            thing("item_bike", "ITEM", "Red bike", description: "A bike"),
            ["id": "", "type": "ITEM", "name": "Nameless thing", "description": "An entity with an empty id", "served": true],
        ]
        for (index, name) in friendNames.enumerated() {
            entities.append(person("f\(index)", name, pagerank: 0.01 + Double(index) / 1000, description: "Friend \(index)"))
        }

        var edges: [[String: Any]] = [
            // Both directions between two people: the same label and the same other person, so the ties merge (×2).
            edge("owner", "friend_of", "p_mara", from: "2019-08-01", flags: ["not_shown@2020", "close_friend"], messages: 40),
            edge("p_mara", "friend_of", "owner", from: "2019-09-01", flags: ["not_confirmed", "close_friend@x"], messages: 12),
            edge("owner", "friend_of", "p_jun", from: "2000-01-01", to: "2024-06-01", status: "ended"),
            edge("owner", "friend_of", "p_local", from: "2023-11-01", status: "planned"),
            // A self-edge on the owner (counted at both ends of the edge, listed once) and another on a quiet person.
            edge("owner", "reflects_on", "owner", from: "2025-01-01", messages: 3),
            edge("p_quiet", "reflects_on", "p_quiet"),
            // Ties that are carded (never listed), with and without a tied-word.
            edge("owner", "lives_in", "pl_lisbon", from: "2021-05-02"),
            edge("p_mara", "works_at", "org_atelier", from: "2020-01-01"),
            edge("owner", "studied_at", "sch_uni", from: "2012-09-01", to: "2016-06-01"),
            edge("p_mara", "romantic", "p_jun"),
            edge("p_jun", "family_of", "p_local"),
            edge("p_local", "member_of", "grp_book"),
            edge("ev_dinner", "event_location", "pl_lisbon"),
            edge("p_mara", "from_place", "pl_porto"),
            // Ties with a word of their own, outgoing and incoming.
            edge("owner", "works_with", "p_jun", from: "2022-03-01", to: "2022-03-01"),
            edge("owner", "does_activity", "act_climb", from: "2023-01-15"),
            edge("owner", "owns", "item_bike", from: "2019-04-01", to: "2021-04-01", endedBy: "superseded"),
            edge("owner", "traveled_to", "pl_porto", from: "2024-07-01", to: "2024-07-09"),
            edge("owner", "traveled_to", "pl_porto", from: "2025-07-01", to: "2025-07-09"),
            edge("owner", "attended", "ev_dinner", from: "2024-03-14"),
            edge("p_mara", "attended", "ev_dinner", from: "2024-03-14"),
            edge("p_jun", "attended", "ev_dinner", from: "2024-03-14"),
            edge("p_jun", "attended", "ev_trip", from: "2025-05-01"),
            edge("owner", "attended", "ev_trip", from: "2025-05-01"),
            edge("ev_trip", "event_activity", "act_climb"),
            edge("act_climb", "located_in", "pl_lisbon", from: "2020-02-01", status: "ended"),
            edge("pl_porto", "located_in", "pl_lisbon"),
            // Words nobody wrote a label for: outgoing "mentor of", incoming "← mentor of".
            edge("p_mara", "mentor_of", "p_card", from: "2021-01-01"),
            edge("p_jun", "mentor_of", "p_card", from: "2021-02-01", flags: ["a_b c"]),
            edge("p_card", "mentor_of", "p_sums", from: "2022-01-01", to: "2023-02-01", status: "ended"),
            // Ends that name nobody in the graph, and an edge with no start at all.
            edge("owner", "knows", "ghost", from: "2020-05-05"),
            edge("ghost", "knows", "p_card", from: "2020-06-06"),
            edge(nil, "mentions", "p_mara"),
            edge("p_sums", "knows", nil, from: "2018-01-01"),
        ]
        for (index, _) in friendNames.enumerated() {
            edges.append(edge("owner", "friend_of", "f\(index)", from: "20\(10 + index)-0\(1 + index % 9)-01", messages: index * 7))
        }
        edges.append(edge(nil, "mentions", nil))

        let payload: [String: Any] = ["entities": entities, "edges": edges]
        return try! JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
    }

    // MARK: Hashing

    private static func sha256(_ text: String) -> String {
        SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// The page without its static style and script: the head's style block and the script after the data.
    private static func dataBearingPart(of page: Data, staticScriptStartsAt marker: String) throws -> String {
        var html = String(decoding: page, as: UTF8.self)
        let styleStart = try #require(html.range(of: "<style>\n"))
        let styleEnd = try #require(html.range(of: "\n</style>"))
        html.replaceSubrange(styleStart.upperBound..<styleEnd.lowerBound, with: "")
        let cut = try #require(html.range(of: marker))
        html.removeSubrange(cut.upperBound...)
        return html
    }

    private static func graphPart(_ page: Data) throws -> String { try dataBearingPart(of: page, staticScriptStartsAt: "ABOUT=null, VERSIONS=[];\n") }
    private static func profilesPart(_ page: Data) throws -> String { try dataBearingPart(of: page, staticScriptStartsAt: "</main><script>\n") }

    // MARK: Pinned bytes

    // Re-pin a hash only for an intended change to that page.
    static let pinnedGraphSHA256 = "b3ad157d7885c95ac05211bc17422f69a2a48358287e59d089aa22916be6eba4"
    static let pinnedProfilesSHA256 = "d545c00f00a14fcbc3aba79cac7c7de2117da7e98e2348693ec135360e92f354"

    @Test func theGraphPageKeepsItsBytes() throws {
        let page = try #require(ClassicKGHTMLRenderer.renderGraphHTML(fromJSONData: Self.inventedGraph(), title: "Your graph"))
        let actual = Self.sha256(try Self.graphPart(page))
        #expect(actual == Self.pinnedGraphSHA256)
    }

    @Test func theProfilesPageKeepsItsBytes() throws {
        let page = try #require(ClassicKGHTMLRenderer.renderProfilesHTML(fromJSONData: Self.inventedGraph(), title: "Profiles", graphLink: "classic-graph.html"))
        let actual = Self.sha256(try Self.profilesPart(page))
        #expect(actual == Self.pinnedProfilesSHA256)
    }
}

// MARK: - One parse, one rank, one index

struct ClassicKGRenderWorkTests {
    private typealias Fixture = ClassicKGRenderIdentityTests

    /// `count` people in a ring, each with a short description (so each has a card) and two ties; plus one person whose only tie is to themselves.
    private static func ring(_ count: Int) -> Data {
        var entities: [[String: Any]] = (0..<count).map {
            ["id": "r\($0)", "type": "PERSON", "name": "Person \($0)", "description": "Ring member \($0)", "pagerank": 0.5]
        }
        entities.append(["id": "solo", "type": "PERSON", "name": "Solo", "description": "Ties to self", "pagerank": 0.5])
        var edges: [[String: Any]] = (0..<count).map {
            ["s": "r\($0)", "o": "r\(($0 + 1) % count)", "predicate": "friend_of", "from": "2020-01-01"]
        }
        edges.append(["s": "solo", "o": "solo", "predicate": "reflects_on"])
        return try! JSONSerialization.data(withJSONObject: ["entities": entities, "edges": edges])
    }

    @Test func aPayloadRendersTheSameBytesAsTheJSONEntryPoints() throws {
        let json = Fixture.inventedGraph()
        let payload = try #require(ClassicKGHTMLRenderer.preparePayload(fromJSONData: json))
        #expect(ClassicKGHTMLRenderer.renderGraphHTML(payload: payload, title: "Your graph")
                == ClassicKGHTMLRenderer.renderGraphHTML(fromJSONData: json, title: "Your graph"))
        #expect(ClassicKGHTMLRenderer.renderProfilesHTML(payload: payload, title: "Profiles", graphLink: "classic-graph.html")
                == ClassicKGHTMLRenderer.renderProfilesHTML(fromJSONData: json, title: "Profiles", graphLink: "classic-graph.html"))
        #expect(ClassicKGHTMLRenderer.preparePayload(fromJSONData: Data("not json".utf8)) == nil)
    }

    @Test func theGraphIsParsedOnceAndBothPagesAreDrawnFromThatOneParse() throws {
        let probe = ClassicKGRenderProbe()
        let payload = try #require(ClassicKGHTMLRenderer.preparePayload(fromJSONData: Fixture.inventedGraph(), probe: probe))
        #expect(probe.jsonParses == 1)
        _ = try #require(ClassicKGHTMLRenderer.renderGraphHTML(payload: payload, title: "Your graph"))
        _ = try #require(ClassicKGHTMLRenderer.renderProfilesHTML(payload: payload, title: "Profiles", graphLink: nil, probe: probe))
        // Nothing is asserted about the probe after the two pages: their entry points take the payload, not JSON, so they cannot parse or
        // rank. That both pages are drawn from this one parse is the bytes (`aPayloadRendersTheSameBytesAsTheJSONEntryPoints`, the pinned hashes).
    }

    @Test func theRankIsOnlyComputedWhenSomeEntityNeedsIt() throws {
        func entity(_ id: String?, _ rank: Any?) -> [String: Any] {
            var e: [String: Any] = ["type": "PERSON", "name": "N"]
            if let id { e["id"] = id }
            if let rank { e["pagerank"] = rank }
            return e
        }
        #expect(!ClassicKGHTMLRenderer.needsPageRank([entity("a", 0.2), entity("b", 1e-9)]))
        #expect(ClassicKGHTMLRenderer.needsPageRank([entity("a", 0.2), entity("b", nil)]), "no rank")
        #expect(ClassicKGHTMLRenderer.needsPageRank([entity("a", 0.0)]), "a rank of zero")
        #expect(ClassicKGHTMLRenderer.needsPageRank([entity("a", -0.5)]), "a negative rank")
        #expect(ClassicKGHTMLRenderer.needsPageRank([entity("a", "high")]), "a rank that is not a number")
        #expect(!ClassicKGHTMLRenderer.needsPageRank([entity(nil, nil)]), "no id: the rank would never be read")
        #expect(!ClassicKGHTMLRenderer.needsPageRank([]))

        // Through the payload: a graph whose entities all carry a rank is never ranked, and keeps the ranks it was given.
        let json = Self.ring(6)
        let probe = ClassicKGRenderProbe()
        let ranked = try #require(ClassicKGHTMLRenderer.preparePayload(fromJSONData: json, probe: probe))
        #expect(probe.pageRankRuns == 0)
        #expect(ranked.entities.allSatisfy { ($0["pagerank"] as? Double) == 0.5 })

        let bare = try JSONSerialization.data(withJSONObject: ["entities": [["id": "a", "type": "PERSON"], ["id": "b", "type": "PERSON", "pagerank": 0.25]],
                                                                "edges": [["s": "a", "o": "b", "predicate": "friend_of"]]])
        let partial = try #require(ClassicKGHTMLRenderer.preparePayload(fromJSONData: bare, probe: probe))
        #expect(probe.pageRankRuns == 1)
        #expect((partial.entities[0]["pagerank"] as? Double ?? 0) > 0, "the entity without a rank got one")
        #expect((partial.entities[1]["pagerank"] as? Double) == 0.25, "the entity with a rank kept it")
    }

    @Test func theEdgeIndexListsEachEdgeForItsTwoEndsOnlyInTheOrderTheyCame() throws {
        let payload = try #require(ClassicKGHTMLRenderer.preparePayload(fromJSONData: Fixture.inventedGraph()))
        let edges = payload.edges
        let index = ClassicKGHTMLRenderer.edgeIndex(for: edges)
        func ends(_ edge: [String: Any]) -> (String, String) { (edge["s"] as? String ?? "", edge["o"] as? String ?? "") }

        for (id, positions) in index {
            #expect(positions == positions.sorted() && Set(positions).count == positions.count, "\(id): in order, each edge once")
            for position in positions {
                let (s, o) = ends(edges[position])
                #expect(s == id || o == id, "\(id): only edges that touch it")
            }
        }
        for (position, edge) in edges.enumerated() {
            let (s, o) = ends(edge)
            #expect(index[s]?.contains(position) == true && index[o]?.contains(position) == true, "edge \(position) is listed for both its ends")
        }
        let listed = index.values.reduce(0) { $0 + $1.count }
        let expected = edges.reduce(0) { total, edge in let (s, o) = ends(edge); return total + (s == o ? 1 : 2) }
        #expect(listed == expected, "a self-edge is listed once, every other edge twice")
        #expect(edges.contains { ends($0).0 == ends($0).1 && !ends($0).0.isEmpty }, "the graph has a self-edge to check")
    }

    @Test func eachCardLooksOnlyAtItsOwnEdgesSoTheWorkGrowsWithTheEdgesNotTheCardsTimesTheEdges() throws {
        for count in [50, 400] {
            let probe = ClassicKGRenderProbe()
            let payload = try #require(ClassicKGHTMLRenderer.preparePayload(fromJSONData: Self.ring(count), probe: probe))
            let page = try #require(ClassicKGHTMLRenderer.renderProfilesHTML(payload: payload, title: "Profiles", graphLink: nil, probe: probe))
            #expect(String(decoding: page, as: UTF8.self).components(separatedBy: "<div class=\"card\"").count - 1 == count + 1, "every entity has a card")
            // Each ring edge touches two cards and the self-edge one: 2 * count + 1 looks in all, not (count + 1) * (count + 1).
            #expect(probe.tieEdgeVisits == 2 * count + 1)
        }
    }
}
