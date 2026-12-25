// ClassicKGHTMLRenderer.swift — Offline, CSP-hardened HTML renderers for a force-directed clickable
// graph canvas and searchable profile cards.
//
// Zero network access, zero external scripts/styles/fonts, single-pass template assembly,
// and strict HTML + <script> JSON escaping.
import Foundation

/// A graph read from its JSON and normalised (every entity carries a rank), once. Both pages are drawn from the same payload, so the
/// JSON is parsed and ranked once per render instead of once per page. Immutable after it is made, so it may be handed between tasks.
public final class ClassicKGPayload: @unchecked Sendable {
    let entities: [[String: Any]]
    let edges: [[String: Any]]

    fileprivate init(entities: [[String: Any]], edges: [[String: Any]]) {
        self.entities = entities
        self.edges = edges
    }

    var dictionary: [String: Any] { ["entities": entities, "edges": edges] }
}

/// Counts the work the renderer does, for tests that check how it grows (not how long it takes).
final class ClassicKGRenderProbe: @unchecked Sendable {
    /// JSON documents parsed.
    var jsonParses = 0
    /// Times the rank was computed.
    var pageRankRuns = 0
    /// Edges looked at while building the ties of the profile cards.
    var tieEdgeVisits = 0
}

public enum ClassicKGHTMLRenderer {
    /// The pages load nothing from anywhere: inline style and script, and `data:` images and fonts only.
    public static let contentSecurityPolicy =
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
        + "img-src data:; font-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'"

    public static let contentSecurityPolicyMetaTag =
        "<meta http-equiv=\"Content-Security-Policy\" content=\"\(contentSecurityPolicy)\">"

    private static let entityTypes = ["PERSON", "PLACE", "ORG", "SCHOOL", "GROUP", "EVENT", "ACTIVITY", "ITEM"]
    /// Every kind of node is drawn in ink: the kinds differ by shape (`MARKS` in the page script), not by colour.
    private static let lightColors = [String](repeating: "#111111", count: entityTypes.count)
    private static let darkColors = lightColors

    private static let profileOrder: [(type: String, heading: String)] = [
        ("PERSON", "People"),
        ("EVENT", "Events"),
        ("PLACE", "Places"),
        ("ORG", "Organizations"),
        ("SCHOOL", "Schools"),
        ("GROUP", "Groups"),
        ("ACTIVITY", "Activities"),
        ("ITEM", "Things"),
    ]

    private static let cardedPredicates: Set<String> = [
        "romantic", "family_of", "lives_in", "from_place", "works_at", "studied_at", "member_of", "event_location",
    ]

    private static let outgoingTieWords: [String: String] = [
        "friend_of": "Friends",
        "works_with": "Works with",
        "does_activity": "Does",
        "owns": "Owns",
        "traveled_to": "Trips",
        "attended": "Went to",
        "event_activity": "Activity",
        "located_in": "Inside",
        "studied_at": "Studied at",
    ]

    private static let incomingTieWords: [String: String] = [
        "attended": "Who went",
        "friend_of": "Friends",
        "works_with": "Works with",
        "located_in": "Has inside",
    ]

    private static let pastFieldLabels: [String: String] = [
        "Lives in": "Past homes",
        "From": "Earlier origin",
        "Works at": "Past roles",
        "Studied at": "Education",
        "Partner": "Past partners",
        "Family": "Family (ended)",
        "Groups": "Past groups",
        "Where": "Past locations",
    ]

    private static let monthNames = [
        "January", "February", "March", "April", "May", "June",
        "July", "August", "September", "October", "November", "December",
    ]

    // MARK: - Public Renderers

    /// Renders the interactive force-directed clickable graph HTML
    /// from UTF-8 graph JSON (`{"entities":[...],"edges":[...]}` or legacy `"facts"`).
    public static func renderGraphHTML(fromJSONData jsonData: Data, title: String = "Knowledge Graph") -> Data? {
        guard let payload = preparePayload(fromJSONData: jsonData) else { return nil }
        return renderGraphHTML(payload: payload, title: title)
    }

    /// The same page from a payload that was already parsed (`preparePayload`).
    public static func renderGraphHTML(payload: ClassicKGPayload, title: String = "Knowledge Graph") -> Data? {
        guard let dataJSON = safeDataBlockJSON(payload.dictionary),
              let typesJSON = safeScriptJSON(entityTypes),
              let lightJSON = safeScriptJSON(lightColors),
              let darkJSON = safeScriptJSON(darkColors) else {
            return nil
        }

        let safeTitle = escapeHTML(title)

        // Single-pass assembly: template pieces are concatenated directly around each escaped value,
        // so user data containing placeholder-like tokens can never trigger secondary substitution.
        var html = ""
        html.reserveCapacity(dataJSON.count + 24_576)
        html += "<!doctype html>"
        html += contentSecurityPolicyMetaTag
        html += "<html><head><meta charset=\"utf-8\"><title>"
        html += safeTitle
        html += "</title><style>\n"
        html += graphCSS
        html += "\n</style></head><body>\n"
        html += "<header id=\"head\"><div id=\"about\"></div><div id=\"top\"><h1 id=\"title\">"
        html += safeTitle
        html += "</h1><input id=\"q\" type=\"search\" placeholder=\"Find a name\"><span id=\"legend\"></span>\n"
        html += "<label class=\"dim\"><input id=\"labels\" type=\"checkbox\"> all names</label><label class=\"dim\" id=\"servedbox\" title=\"What your assistant would be given: you, your contacts, recurring people and events, and the connections that touch them\"><input id=\"served\" type=\"checkbox\"> only what your assistant would see</label><span class=\"dim\">ring: key node · shaded area: that contact's conversation · hollow, inside it: local to that conversation · hollow, outside any: local to a group chat or a year text · loops on you: your month and year summaries, edges from you to yourself</span><button id=\"rest\" title=\"With a node selected: dim or hide everything not touching it (Esc or a click on empty space clears)\">Dim rest</button><span id=\"count\"></span></div></header>\n"
        html += "<div id=\"wrap\"><div id=\"stage\"><canvas id=\"c\"></canvas><div id=\"stageTop\"><button id=\"back\" hidden>← Back to overview</button><div id=\"overviewChip\" hidden></div><div id=\"crumbBar\" hidden></div></div><div id=\"tip\"></div></div><div id=\"side\"><p class=\"dim\">Click a node to see what the graph holds about it. Drag to move, scroll to zoom.</p></div></div>\n"
        html += "<details><summary>All connections as a table</summary><table id=\"tbl\"><tr><th>Who</th><th>Relation</th><th>To</th><th>Status</th><th>From</th><th>Until</th><th>Flags</th><th>Messages</th></tr></table></details>\n"
        // The graph data is a JSON block the page reads with JSON.parse: much quicker to load than the same data as a JavaScript object literal.
        html += "<script type=\"application/json\" id=\"kg\">"
        html += dataJSON
        html += "</script>\n<script>\n"
        html += "const DATA=JSON.parse(document.getElementById('kg').textContent);\n"
        html += "const TYPES="
        html += typesJSON
        html += ", LIGHT="
        html += lightJSON
        html += ", DARK="
        html += darkJSON
        html += ", ABOUT=null, VERSIONS=[];\n"
        html += graphJS
        html += "\n</script></body></html>"

        return Data(html.utf8)
    }

    /// Renders the browsable card directory HTML from UTF-8 graph JSON.
    public static func renderProfilesHTML(
        fromJSONData jsonData: Data,
        title: String = "Profiles",
        graphLink: String? = nil
    ) -> Data? {
        guard let payload = preparePayload(fromJSONData: jsonData) else { return nil }
        return renderProfilesHTML(payload: payload, title: title, graphLink: graphLink)
    }

    /// The same page from a payload that was already parsed (`preparePayload`).
    public static func renderProfilesHTML(payload: ClassicKGPayload, title: String = "Profiles", graphLink: String? = nil) -> Data? {
        renderProfilesHTML(payload: payload, title: title, graphLink: graphLink, cards: [:], probe: nil)
    }

    /// The same page, with what the app has worked out for its people, occasions and places (`cards`, by id): their cards here then say what
    /// their cards say everywhere else in the app.
    package static func renderProfilesHTML(
        payload: ClassicKGPayload, title: String = "Profiles", graphLink: String? = nil, cards: [String: ClassicKGCard]
    ) -> Data? {
        renderProfilesHTML(payload: payload, title: title, graphLink: graphLink, cards: cards, probe: nil)
    }

    /// Which profiles the page has, in its order, and what was counted to decide it. A search box asks it too
    /// (`names(in:)`), so that it never promises a card that is not there.
    private struct ProfileIndex {
        static let hubEntityTypes: Set<String> = ["PLACE", "ACTIVITY", "SCHOOL", "ORG", "GROUP"]
        private(set) var edgeCounts: [String: Int] = [:]
        private(set) var byID: [String: [String: Any]] = [:]
        private(set) var hubPeople: [String: Set<String>] = [:]
        private(set) var sections: [(kind: String, heading: String, entities: [[String: Any]])] = []
        private(set) var onPage: Set<String> = []

        init(_ payload: ClassicKGPayload) {
            let entities = payload.entities, edges = payload.edges
            for edge in edges {
                if let s = stringValue(edge["s"]) { edgeCounts[s, default: 0] += 1 }
                if let o = stringValue(edge["o"]) { edgeCounts[o, default: 0] += 1 }
            }

            var typeByID: [String: String] = [:]
            var ownerIDs: Set<String> = []
            byID.reserveCapacity(entities.count)
            for ent in entities {
                if let id = stringValue(ent["id"]) {
                    byID[id] = ent
                    typeByID[id] = (stringValue(ent["type"]) ?? "").uppercased()
                    if stringValue(ent["identity"])?.lowercased() == "owner" {
                        ownerIDs.insert(id)
                    }
                }
            }

            let hubEntityTypes = Self.hubEntityTypes
            for edge in edges {
                guard let s = stringValue(edge["s"]), let o = stringValue(edge["o"]) else { continue }
                let st = typeByID[s] ?? ""
                let ot = typeByID[o] ?? ""
                if st == "PERSON", !ownerIDs.contains(s), hubEntityTypes.contains(ot) {
                    hubPeople[o, default: []].insert(s)
                } else if ot == "PERSON", !ownerIDs.contains(o), hubEntityTypes.contains(st) {
                    hubPeople[s, default: []].insert(o)
                }
            }

            func sortWeight(_ e: [String: Any]) -> (Int, Double, Int, String) {
                let id = stringValue(e["id"]) ?? ""
                let isOwner = (stringValue(e["identity"])?.lowercased() == "owner") ? 0 : 1
                let pr = doubleValue(e["pagerank"]) ?? 0.0
                let roundedPR = -((pr * 1e12).rounded() / 1e12)
                let linesCount = (e["lines"] as? [Any])?.count ?? 0
                let sumCount = (e["summaries"] as? [Any])?.count ?? 0
                let richness = -(linesCount + (edgeCounts[id] ?? 0) + 3 * sumCount)
                let name = (stringValue(e["name"]) ?? "").lowercased()
                return (isOwner, roundedPR, richness, name)
            }

            // Which profiles the page has comes first: a card links only to a profile that is there.

            for (kind, heading) in profileOrder {
                let candidates: [[String: Any]] = entities.filter { e in
                    let entType = (stringValue(e["type"]) ?? "").uppercased()
                    guard entType == kind else { return false }
                    let id = stringValue(e["id"]) ?? ""
                    let deg = edgeCounts[id] ?? 0
                    let desc = (stringValue(e["description"]) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    let longDesc = (stringValue(e["long_description"]) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    let hasCard = hasVisibleCardData(e["card"] as? [String: Any])
                    let hasSummaries = !((e["summaries"] as? [[String: Any]]) ?? []).isEmpty
                    let isKey = (stringValue(e["kind"]) == "key")
                        || (stringValue(e["identity"]) == "owner")
                        || (stringValue(e["identity"]) == "contact")
                    let served = (e["served"] as? Bool) == true

                    if kind == "EVENT" {
                        return deg >= 2 || !desc.isEmpty || !longDesc.isEmpty || hasCard
                    }
                    if kind == "PERSON" {
                        return !desc.isEmpty || !longDesc.isEmpty || isKey || hasCard || hasSummaries || deg >= 1
                    }
                    // A group chat has its own months, and no edges unless people also talk about it by name.
                    if kind == "GROUP", hasSummaries { return true }
                    if !desc.isEmpty || !longDesc.isEmpty {
                        return !longDesc.isEmpty || isKey || deg >= 1 || served
                    }
                    return hubEntityTypes.contains(kind) && (hubPeople[id]?.count ?? 0) >= 2
                }

                let sorted = candidates.sorted { lhs, rhs in
                    let a = sortWeight(lhs)
                    let b = sortWeight(rhs)
                    if a.0 != b.0 { return a.0 < b.0 }
                    if a.1 != b.1 { return a.1 < b.1 }
                    if a.2 != b.2 { return a.2 < b.2 }
                    return a.3 < b.3
                }

                guard !sorted.isEmpty else { continue }
                // Group chats have a section and a tab of their own: the Groups tab ranks places, schools and groups by the people connected to them.
                let isChat = { (e: [String: Any]) in kind == "GROUP" && !((e["summaries"] as? [[String: Any]]) ?? []).isEmpty }
                let chats = sorted.filter(isChat), others = sorted.filter { !isChat($0) }
                if !chats.isEmpty { sections.append((kind, "Group chats", chats)) }
                if !others.isEmpty { sections.append((kind, heading, others)) }
                onPage.formUnion(sorted.compactMap { stringValue($0["id"]) })
            }
        }
    }

    /// Everything in the graph with a name, for a search box.
    package static func names(in payload: ClassicKGPayload) -> [ClassicKGName] {
        let index = ProfileIndex(payload)
        return payload.entities.compactMap { entity in
            guard let id = stringValue(entity["id"]), let name = stringValue(entity["name"])?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty else { return nil }
            return ClassicKGName(
                id: id, name: name, aliases: distinctAliases(name: name, rawNames: stringArray(entity["names"])), type: (stringValue(entity["type"]) ?? "").uppercased(),
                isOwner: stringValue(entity["identity"])?.lowercased() == "owner", rank: doubleValue(entity["pagerank"]) ?? 0, hasProfile: index.onPage.contains(id)
            )
        }
    }

    /// What people in the graph share. A place counts as the city that `cityOf` says it is in, and a place without one (a country, a bar) is left
    /// out; without `cityOf` every place counts as itself.
    package static func shared(in payload: ClassicKGPayload, cityOf: [String: String]?) -> [ClassicKGShared] {
        let index = ProfileIndex(payload)
        var people: [String: Set<String>] = [:]
        for (id, tied) in index.hubPeople {
            let isPlace = stringValue(index.byID[id]?["type"])?.uppercased() == "PLACE"
            guard let at = isPlace && cityOf != nil ? cityOf?[id] : id, index.byID[at] != nil else { continue }
            people[at, default: []].formUnion(tied)
        }
        return people.compactMap { id, people in
            guard let entity = index.byID[id], let name = stringValue(entity["name"])?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty else { return nil }
            return ClassicKGShared(id: id, name: name, type: (stringValue(entity["type"]) ?? "").uppercased(), people: people)
        }
    }

    static func renderProfilesHTML(
        payload: ClassicKGPayload, title: String, graphLink: String?, cards: [String: ClassicKGCard] = [:], probe: ClassicKGRenderProbe?
    ) -> Data? {
        let entities = payload.entities
        let edges = payload.edges
        // Each card is given only the edges of its own entity, looked up here once, not found again for every card.
        let edgeIndex = edgeIndex(for: edges)

        let index = ProfileIndex(payload)
        let sections = index.sections, edgeCounts = index.edgeCounts, hubPeople = index.hubPeople, hubEntityTypes = ProfileIndex.hubEntityTypes

        let total = sections.reduce(0) { $0 + $1.entities.count }
        let people = ProfilePeople(byID: index.byID, cards: cards, onPage: index.onPage)
        var sectionsHTML = ""
        for section in sections {
            sectionsHTML += "<h2>\(escapeHTML(section.heading)) <span class='dim'>\(section.entities.count)</span></h2>"
            for ent in section.entities {
                let id = stringValue(ent["id"]) ?? ""
                let ownEdges: [[String: Any]] = stringValue(ent["id"]).map { eid in (edgeIndex[eid] ?? []).map { edges[$0] } } ?? []
                sectionsHTML += renderProfileCard(
                    ent,
                    card: cards[id],
                    edgeCount: edgeCounts[id] ?? 0,
                    connectedPeopleCount: hubEntityTypes.contains(section.kind) ? (hubPeople[id]?.count ?? 0) : 0,
                    edges: ownEdges,
                    people: people,
                    probe: probe
                )
            }
        }

        let safeLinkHTML: String
        if let safeLink = safeRelativeHref(graphLink) {
            safeLinkHTML = " <a href=\"\(escapeHTML(safeLink))\">open the graph</a>"
        } else {
            safeLinkHTML = ""
        }

        let safeTitle = escapeHTML(title)
        var html = ""
        html.reserveCapacity(sectionsHTML.count + 8_192)
        html += "<!doctype html>"
        html += contentSecurityPolicyMetaTag
        html += "<html><head><meta charset='utf-8'><title>"
        html += safeTitle
        html += "</title><style>\n"
        html += profilesCSS
        html += "\n</style></head><body><main><h1>"
        html += safeTitle
        html += "</h1><p class='dim'>One card for everyone and everything in this graph. Private and stored only on this Mac.</p>"
        html += "<div id='bar'><input id='q' type='search' placeholder='Search names' aria-label='Search names'><button type='button' id='backTo' hidden></button><span class='dim' id='n' role='status'>\(total) shown</span><label class='dim' id='servedbox' title='What your assistant would be given: you, your contacts, recurring people and events, and the connections that touch them'><input id='served' type='checkbox'> only what your assistant would see</label>\(safeLinkHTML)</div>"
        html += sectionsHTML
        html += "</main><script>\n"
        html += profilesJS
        html += "\n</script></body></html>"

        return Data(html.utf8)
    }

    // MARK: - Payload Normalization & PageRank

    /// Parses the graph JSON once and gives every entity a rank (the page script orders and sizes by it). Nil when the JSON is not an object.
    public static func preparePayload(fromJSONData jsonData: Data) -> ClassicKGPayload? {
        preparePayload(fromJSONData: jsonData, probe: nil)
    }

    static func preparePayload(fromJSONData jsonData: Data, probe: ClassicKGRenderProbe?) -> ClassicKGPayload? {
        guard let root = (try? JSONSerialization.jsonObject(with: jsonData)) as? [String: Any] else {
            return nil
        }
        probe?.jsonParses += 1
        let rawEntities = root["entities"] as? [[String: Any]] ?? []
        let rawEdges: [[String: Any]]
        if let e = root["edges"] as? [[String: Any]] {
            rawEdges = e
        } else if let f = root["facts"] as? [[String: Any]] {
            rawEdges = f
        } else {
            rawEdges = []
        }

        // The computed ranks only fill in entities that have none; when every entity already has one, they would go unused.
        var ranks: [String: Double] = [:]
        if needsPageRank(rawEntities) {
            probe?.pageRankRuns += 1
            ranks = computePageRank(entities: rawEntities, edges: rawEdges)
        }
        let enrichedEntities: [[String: Any]] = rawEntities.map { ent in
            var copy = ent
            if let id = stringValue(ent["id"]) {
                let existingPR = doubleValue(ent["pagerank"]) ?? 0.0
                if !existingPR.isFinite || existingPR <= 0.0 {
                    copy["pagerank"] = ranks[id] ?? 0.0
                }
            }
            return copy
        }

        return ClassicKGPayload(entities: enrichedEntities, edges: rawEdges)
    }

    /// Whether any entity that has an id lacks a finite, positive rank (the only entities the computed rank is ever written to).
    static func needsPageRank(_ entities: [[String: Any]]) -> Bool {
        entities.contains { ent in
            guard stringValue(ent["id"]) != nil else { return false }
            let existing = doubleValue(ent["pagerank"]) ?? 0.0
            return !existing.isFinite || existing <= 0.0
        }
    }

    /// For each entity id, the positions (in the order the edges came) of the edges that start or end at it. An edge with no start or end
    /// counts as "" there, as the ties read it. An edge from an entity to itself is listed once.
    static func edgeIndex(for edges: [[String: Any]]) -> [String: [Int]] {
        var index: [String: [Int]] = [:]
        for (position, edge) in edges.enumerated() {
            let s = stringValue(edge["s"]) ?? ""
            let o = stringValue(edge["o"]) ?? ""
            index[s, default: []].append(position)
            if o != s { index[o, default: []].append(position) }
        }
        return index
    }

    private static func computePageRank(
        entities: [[String: Any]],
        edges: [[String: Any]],
        damping: Double = 0.85,
        iterations: Int = 40
    ) -> [String: Double] {
        var ids: [String] = []
        ids.reserveCapacity(entities.count)
        var indexByID: [String: Int] = [:]
        indexByID.reserveCapacity(entities.count)
        var ownerIndex: Int?

        for ent in entities {
            guard let id = stringValue(ent["id"]), !id.isEmpty, indexByID[id] == nil else { continue }
            let idx = ids.count
            ids.append(id)
            indexByID[id] = idx
            if ownerIndex == nil, stringValue(ent["identity"])?.lowercased() == "owner" {
                ownerIndex = idx
            }
        }
        guard !ids.isEmpty else { return [:] }
        let n = ids.count

        var adj = Array(repeating: [(to: Int, weight: Double)](), count: n)
        var outWeight = Array(repeating: 0.0, count: n)
        for edge in edges {
            guard let s = stringValue(edge["s"]),
                  let o = stringValue(edge["o"]),
                  s != o,
                  let u = indexByID[s],
                  let v = indexByID[o] else { continue }
            let msgs = max(0, intValue(edge["messages"]) ?? 0)
            let w = 1.0 + log1p(Double(msgs))
            adj[u].append((v, w))
            adj[v].append((u, w))
            outWeight[u] += w
            outWeight[v] += w
        }

        var rank = Array(repeating: 1.0 / Double(n), count: n)
        if let ownerIndex {
            rank = Array(repeating: 0.0, count: n)
            rank[ownerIndex] = 1.0
        }

        for _ in 0..<iterations {
            var next = Array(repeating: 0.0, count: n)
            var dangling = 0.0
            for i in 0..<n {
                if outWeight[i] <= 0.0 {
                    dangling += rank[i]
                } else {
                    let share = damping * rank[i] / outWeight[i]
                    for (nb, w) in adj[i] {
                        next[nb] += share * w
                    }
                }
            }
            let teleport = (1.0 - damping) + damping * dangling
            if let ownerIndex {
                next[ownerIndex] += teleport
            } else {
                let each = teleport / Double(n)
                for i in 0..<n { next[i] += each }
            }
            rank = next
        }

        var out: [String: Double] = [:]
        out.reserveCapacity(n)
        for (idx, id) in ids.enumerated() {
            out[id] = rank[idx].isFinite ? rank[idx] : 0.0
        }
        return out
    }

    // MARK: - Profiles Card Rendering

    private static func hasVisibleCardData(_ card: [String: Any]?) -> Bool {
        guard let card else { return false }
        if let b = stringValue(card["birthday"]), !b.isEmpty { return true }
        if let alts = card["birthday_also"] as? [Any], !alts.isEmpty { return true }
        if let a = card["allergies"] as? [Any], !a.isEmpty { return true }
        if let d = card["diet"] as? [Any], !d.isEmpty { return true }
        if let f = card["fields"] as? [[String: Any]], !f.isEmpty { return true }
        return false
    }

    /// Everyone and everything a card can name, and which of them have a card on this page.
    private struct ProfilePeople {
        let byID: [String: [String: Any]]
        let cards: [String: ClassicKGCard]
        let onPage: Set<String>

        func name(_ id: String) -> String? { cards[id]?.name ?? ClassicKGHTMLRenderer.stringValue(byID[id]?["name"]) }
    }

    /// A labelled line of a folded part; `html` is escaped already.
    private struct ProfileRow {
        let label: String
        let html: String
        var date: String?
    }

    /// An edge a card reads for its facts or its boxes: the predicate, whether the card's own entity is its subject, and the label.
    private struct ProfileLink {
        let predicate: String
        let isSubject: Bool
        let label: String
        /// People in boxes, not names on a line. The first one of a kind that finds anybody is drawn.
        var isPeople = false
        /// Still true once the edge has ended.
        var keepsEnded = false
        /// The folded connections do not list it, so a long one is given there in full.
        var isCarded: Bool { ClassicKGHTMLRenderer.cardedPredicates.contains(predicate) }
    }

    /// What suits each kind, in the card's order. What the app has worked out (`ClassicKGCard`) wins over an edge with the same label.
    private static let profileLinks: [String: [ProfileLink]] = [
        "PERSON": [
            .init(predicate: "lives_in", isSubject: true, label: "Lives"),
            .init(predicate: "works_at", isSubject: true, label: "Work"),
            .init(predicate: "friend_of", isSubject: true, label: "Knows", isPeople: true),
            .init(predicate: "friend_of", isSubject: false, label: "Knows", isPeople: true),
        ],
        "EVENT": [
            .init(predicate: "event_location", isSubject: true, label: "Where"),
            .init(predicate: "event_activity", isSubject: true, label: "Activity"),
            .init(predicate: "attended", isSubject: false, label: "Who was there", isPeople: true, keepsEnded: true),
        ],
        "PLACE": [
            .init(predicate: "located_in", isSubject: true, label: "Inside"),
            .init(predicate: "located_in", isSubject: false, label: "Has inside"),
            .init(predicate: "event_location", isSubject: false, label: "Events here", keepsEnded: true),
            .init(predicate: "lives_in", isSubject: false, label: "Lives here", isPeople: true),
        ],
        "ORG": [
            .init(predicate: "located_in", isSubject: true, label: "Where"),
            .init(predicate: "located_in", isSubject: false, label: "Has inside"),
            .init(predicate: "works_at", isSubject: false, label: "Works here", isPeople: true),
            .init(predicate: "member_of", isSubject: false, label: "Members", isPeople: true),
        ],
        "SCHOOL": [
            .init(predicate: "located_in", isSubject: true, label: "Where"),
            .init(predicate: "studied_at", isSubject: false, label: "Studied here", isPeople: true, keepsEnded: true),
            .init(predicate: "works_at", isSubject: false, label: "Works here", isPeople: true),
        ],
        "GROUP": [
            .init(predicate: "located_in", isSubject: true, label: "Where"),
            .init(predicate: "member_of", isSubject: false, label: "Members", isPeople: true),
        ],
        "ACTIVITY": [
            .init(predicate: "event_activity", isSubject: false, label: "Events", keepsEnded: true),
            .init(predicate: "does_activity", isSubject: false, label: "Who does it", isPeople: true),
        ],
        "ITEM": [
            .init(predicate: "owns", isSubject: false, label: "Belongs to", isPeople: true),
        ],
    ]

    private static let mostBoxes = 8
    private static let mostNames = 3

    /// The facts and rows of boxes the entity's own edges give, with the full list of any that was cut short and is not folded elsewhere.
    /// Plans and unconfirmed edges are left to the folded connections, which say what they are.
    private static func linkedFacts(
        _ e: [String: Any], type: String, edges: [[String: Any]], people: ProfilePeople
    ) -> (facts: [ClassicKGCard.Fact], boxes: [ClassicKGCard.People], full: [ProfileRow]) {
        guard let eid = stringValue(e["id"]), let links = profileLinks[type] else { return ([], [], []) }
        var facts: [ClassicKGCard.Fact] = []
        var boxes: [ClassicKGCard.People] = []
        var full: [ProfileRow] = []
        for link in links {
            var seen: Set<String> = []
            var others: [(id: String, name: String, rank: Double)] = []
            for edge in edges where stringValue(edge["predicate"]) == link.predicate {
                guard stringValue(edge[link.isSubject ? "s" : "o"]) == eid, let other = stringValue(edge[link.isSubject ? "o" : "s"]), other != eid,
                      let entity = people.byID[other], let name = people.name(other), !name.isEmpty else { continue }
                let status = stringValue(edge["status"]) ?? ""
                guard status != "planned", status != "ended" || link.keepsEnded else { continue }
                let flags = stringArray(edge["flags"]).map { cleanFlag($0.split(separator: "@").first.map(String.init) ?? "") }
                guard !flags.contains("unconfirmed"), !flags.contains("stale plan") else { continue }
                if link.isPeople {
                    guard (stringValue(entity["type"]) ?? "").uppercased() == "PERSON", stringValue(entity["identity"]) != "owner" else { continue }
                }
                if seen.insert(other).inserted { others.append((other, name, doubleValue(entity["pagerank"]) ?? 0)) }
            }
            guard !others.isEmpty else { continue }
            others.sort { $0.rank != $1.rank ? $0.rank > $1.rank : $0.name < $1.name }
            if link.isPeople {
                let found = others.map { ClassicKGCard.Person(id: $0.id, name: $0.name) }
                if let same = boxes.firstIndex(where: { $0.label == link.label }) {
                    let known = Set(boxes[same].people.map(\.id))
                    boxes[same] = .init(label: link.label, people: boxes[same].people + found.filter { !known.contains($0.id) })
                } else {
                    boxes.append(.init(label: link.label, people: found))
                }
            } else {
                let rest = others.count - mostNames
                let names = others.prefix(mostNames).map(\.name).joined(separator: ", ")
                facts.append(.init(label: link.label, value: rest > 0 ? "\(names) and \(rest) more" : names))
            }
            if link.isCarded, others.count > (link.isPeople ? mostBoxes : mostNames) {
                full.append(ProfileRow(label: link.label, html: escapeHTML(others.map(\.name).joined(separator: "; "))))
            }
        }
        return (facts, boxes, full)
    }

    private static let kindWords: [String: String] = [
        "EVENT": "Event", "PLACE": "Place", "ORG": "Organization", "SCHOOL": "School", "GROUP": "Group", "ACTIVITY": "Activity", "ITEM": "Thing",
    ]
    private static let hubKindWords: [String: String] = [
        "PLACE": "place", "ACTIVITY": "activity", "SCHOOL": "school", "ORG": "org", "GROUP": "group",
    ]

    /// One card, in the order of the app's person card: name and facts beside the chart, a long line, a short bio, what to catch up about, who they know.
    /// Everything else the graph holds is under it, folded.
    private static func renderProfileCard(
        _ e: [String: Any],
        card workedOut: ClassicKGCard?,
        edgeCount: Int,
        connectedPeopleCount: Int,
        edges: [[String: Any]],
        people: ProfilePeople,
        probe: ClassicKGRenderProbe?
    ) -> String {
        let card = workedOut ?? ClassicKGCard()
        let name = card.name ?? stringValue(e["name"]) ?? ""
        let entType = (stringValue(e["type"]) ?? "").uppercased()
        let identity = stringValue(e["identity"]) ?? ""

        let kindWord = kindWords[entType].map { connectedPeopleCount >= 2 ? "\($0) · \(connectedPeopleCount) people" : $0 }
        let aside = [identity == "owner" ? "You" : kindWord, card.aside].compactMap { $0 }.joined(separator: " · ")
        let asideHTML = aside.isEmpty ? "" : "<span class=\"tag\">\(escapeHTML(aside))</span>"

        // A person the app has worked out is said in full: an edge adds nothing to their card, only to what is folded under it.
        let linked = linkedFacts(e, type: entType == "PERSON" && workedOut != nil ? "" : entType, edges: edges, people: people)
        let facts = card.facts + linked.facts.filter { fact in !card.facts.contains { $0.label == fact.label || $0.value == fact.value } }
        let boxes = (card.people.map { [$0] } ?? []) + linked.boxes.filter { $0.label != card.people?.label }

        let (short, storyHTML) = renderProfileBiography(e, card: card, isPerson: entType == "PERSON")
        let (nowFields, pastFields) = renderProfileFields(e["card"] as? [String: Any])
        // The app has a person's interests at the top of the card, and only there.
        let tied = entType == "PERSON" && workedOut != nil ? edges.filter { stringValue($0["predicate"]) != "does_activity" } : edges
        let (nowTies, extraTies) = renderProfileTies(entity: e, edges: tied, byID: people.byID, probe: probe)

        // What the card shows above is not said again in the same words, nor a detail twice.
        let shown = Dictionary((facts + (card.wideFact.map { [$0] } ?? [])).map { ($0.label, escapeHTML($0.value)) }, uniquingKeysWith: { first, _ in first })
        let fieldLabels = Set(nowFields.map(\.label))
        let more = card.moreFacts.filter { !fieldLabels.contains($0.label) }.map(row)
        var details = more + nowFields.filter { shown[$0.label] != $0.html && (!["Birthday", "Allergies"].contains($0.label) || shown[$0.label] == nil) }
        if let row = card.people, row.people.count > mostBoxes {
            details.append(ProfileRow(label: row.label, html: escapeHTML(row.people.map(\.name).joined(separator: "; "))))
        }
        details += linked.full.filter { full in full.label != card.people?.label }
        let hasDetails = !details.isEmpty || !card.remembered.isEmpty
        var detailsBody = rowsHTML(details)
        if !card.remembered.isEmpty { detailsBody += "<h4>Remembered details</h4>" + rowsHTML(card.remembered.map(row), kind: "kept") }
        if !nowTies.isEmpty { detailsBody += (hasDetails ? "<h4>Connections</h4>" : "") + rowsHTML(nowTies) }
        let aliases = distinctAliases(name: name, rawNames: stringArray(e["names"]) + [stringValue(e["name"]) ?? ""])
        let past = pastFields + extraTies
        let aliasRow = aliases.isEmpty ? [] : [ProfileRow(label: "Also written as", html: escapeHTML(aliases.prefix(10).joined(separator: ", ")))]
        let sources = sourcesLine(e, identity: identity, edgeCount: edgeCount)
        let sourceRow = sources.isEmpty ? [] : [ProfileRow(label: "On record", html: escapeHTML(sources))]
        // With nothing earlier to say, the last lines join the details instead of standing in a fold of their own.
        let laterParts = [aliases.isEmpty ? nil : "Aliases", sources.isEmpty ? nil : "Sources"]
        let detailParts = [hasDetails ? "Details" : nil, nowTies.isEmpty ? nil : "Connections"]
        let isShort = past.isEmpty && !detailsBody.isEmpty
        if isShort { detailsBody += rowsHTML(aliasRow + sourceRow, kind: "end") }
        let detailsHTML = detailsBody.isEmpty ? "" : fold(detailParts + (isShort ? laterParts : []), kind: "kvbox", detailsBody)
        let histRows = isShort ? [] : past + aliasRow + sourceRow
        let histHTML = histRows.isEmpty ? "" : fold([past.isEmpty ? nil : "Earlier details"] + laterParts, kind: "hist", rowsHTML(histRows))

        let factRows = facts.map { "<div><dt>\(escapeHTML($0.label))</dt><dd>\(escapeHTML($0.value))</dd></div>" }.joined()
        let factsHTML = facts.isEmpty ? "" : "<dl class=\"facts\">\(factRows)</dl>"
        let wideHTML = card.wideFact.map { "<dl class=\"facts wide\"><div><dt>\(escapeHTML($0.label))</dt><dd>\(escapeHTML($0.value))</dd></div></dl>" } ?? ""
        let chartHTML = card.chart.map(renderProfileChart) ?? ""
        let catchUpHTML = card.catchUp.map { item -> String in
            let whole = item.said == item.prompt ? "" : " title=\"\(escapeHTML(item.said))\""
            let note = item.note.map { "<p class=\"dim\">\(escapeHTML($0))</p>" } ?? ""
            return "<section class=\"catchup\"><h4>Catch up with them about</h4><div\(whole)><p class=\"ask\">\(escapeHTML(item.prompt))</p>\(note)</div></section>"
        } ?? ""
        // As on the app's card. On a narrow page they follow each other in this order.
        let whoHTML = "<div class=\"who\"><div class=\"cardhead\"><h3>\(escapeHTML(name))</h3>\(asideHTML)</div>\(factsHTML)</div>"
        let shortHTML = short.isEmpty ? "" : "<p class=\"short\">\(escapeHTML(short))</p>"
        let restHTML = shortHTML + storyHTML + catchUpHTML + boxes.map { boxesHTML($0, people: people) }.joined()

        let searchText = ([name] + aliases).joined(separator: " ").lowercased()
        let servedAttr = (e["served"] as? Bool).map { $0 ? " data-s=\"y\"" : " data-s=\"n\"" } ?? ""
        let hubAttrs = hubKindWords[entType].flatMap {
            connectedPeopleCount > 0 ? " data-people=\"\(connectedPeopleCount)\" data-hubkind=\"\($0)\"" : nil
        } ?? ""
        let idAttr = stringValue(e["id"]).map { " id=\"entity=\(escapeHTML($0))\"" } ?? ""

        var html = "<div class=\"card\"\(idAttr) data-t=\"\(escapeHTML(searchText))\"\(servedAttr)\(hubAttrs)>"
        html += "<div class=\"\(chartHTML.isEmpty ? "cols one" : "cols")\">\(whoHTML)\(chartHTML)</div>\(wideHTML)"
        html += "<button type=\"button\" class=\"copybtn\" title=\"Copy card text to share\">Copy card</button>"
        if !restHTML.isEmpty { html += "<div class=\"rest\">\(restHTML)</div>" }
        html += "<div class=\"folds\">" + renderProfileSummaries(e)
        html += detailsHTML + histHTML + "</div></div>"
        return html
    }

    /// A folded part under its heading. Most are never opened and they are most of the page, so the body waits as a comment, which costs the
    /// page next to nothing, and becomes elements when it is first opened (`unfold` in the page script). Nothing in it can end the comment
    /// early: every ">" of the graph's own words is escaped, and the markup here never puts one after "--".
    private static func fold(_ title: String, count: Int? = nil, kind: String, _ body: String) -> String {
        let countHTML = count.map { " <span class=\"dim\">\($0)</span>" } ?? ""
        return "<details class=\"fold \(kind)\"><summary>\(kind == "bio" ? "<span>\(escapeHTML(title))</span>" : escapeHTML(title))\(countHTML)</summary><!--\(body)--></details>"
    }

    /// The heading names what is inside: "Earlier details, aliases and sources".
    private static func fold(_ parts: [String?], kind: String, _ body: String) -> String {
        let words = parts.compactMap { $0 }.enumerated().map { $0.offset == 0 ? $0.element : $0.element.lowercased() }
        let title = words.count > 1 ? "\(words.dropLast().joined(separator: ", ")) and \(words[words.count - 1])" : words.first ?? ""
        return fold(title, kind: kind, body)
    }

    private static func row(_ fact: ClassicKGCard.Fact) -> ProfileRow {
        ProfileRow(label: fact.label, html: escapeHTML(fact.value), date: fact.date)
    }

    private static func rowsHTML(_ rows: [ProfileRow], kind: String = "kv") -> String {
        guard !rows.isEmpty else { return "" }
        return "<dl class=\"\(kind)\">" + rows.map { row in
            let date = row.date.map { "<dd class=\"date\">\(escapeHTML($0))</dd>" } ?? ""
            return "<div><dt>\(escapeHTML(row.label))</dt><dd>\(row.html)</dd>\(date)</div>"
        }.joined() + "</dl>"
    }

    /// Where the card comes from: whose chat it was found in and how much there is about it.
    private static func sourcesLine(_ e: [String: Any], identity: String, edgeCount: Int) -> String {
        let linesCount = (e["lines"] as? [Any])?.count ?? 0
        let sumCount = (e["summaries"] as? [Any])?.count ?? 0
        return [
            identity == "contact" ? "contact" : (identity != "owner" && stringValue(e["kind"]) == "local" ? "1 chat" : ""),
            edgeCount > 0 ? countWord(edgeCount, "edge") : "",
            linesCount > 0 ? countWord(linesCount, "note") : "",
            (sumCount > 0 && identity != "owner") ? countWord(sumCount, "month") : "",
        ].filter { !$0.isEmpty }.joined(separator: " · ")
    }

    /// Boxes go to the profile they name when the page has it. Somebody the page leaves out altogether is not named here either.
    private static func boxesHTML(_ row: ClassicKGCard.People, people: ProfilePeople) -> String {
        let named = row.people.filter { person in person.id.map { people.byID[$0] != nil } ?? true }
        guard !named.isEmpty else { return "" }
        let boxes = named.prefix(mostBoxes).map { person in
            if let id = person.id, people.onPage.contains(id) {
                return "<a href=\"#entity=\(escapeHTML(fragment(id)))\">\(escapeHTML(person.name))</a>"
            }
            return "<span class=\"box\">\(escapeHTML(person.name))</span>"
        }.joined()
        let rest = named.count > mostBoxes ? "<span class=\"dim\">and \(named.count - mostBoxes) more</span>" : ""
        return "<div class=\"knows\"><h4>\(escapeHTML(row.label))</h4>\(boxes)\(rest)</div>"
    }

    /// An id as it stands after `#entity=`, as the app writes the address of a node on the Graph page.
    private static func fragment(_ id: String) -> String {
        id.addingPercentEncoding(withAllowedCharacters: unreserved) ?? ""
    }

    private static let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")

    /// A thin bar a month, taller and darker the more there is. A month is 10 wide whatever the page's width; heights are points.
    private static func renderProfileChart(_ chart: ClassicKGCard.Chart) -> String {
        func number(_ value: Double) -> String {
            let rounded = (value * 10).rounded() / 10
            return rounded == rounded.rounded() ? String(Int(rounded)) : String(rounded)
        }
        // One path for each of the ten colors: a page has hundreds of these charts.
        var paths = [String](repeating: "", count: 10)
        for (index, bar) in chart.bars.enumerated() {
            guard let bar, paths.indices.contains(bar.level) else { continue }
            paths[bar.level] += "M\(number((Double(index) + (1 - chart.share) / 2) * 10)) \(number(chart.height))v-\(number(bar.tall))h\(number(chart.share * 10))v\(number(bar.tall))z"
        }
        let bars = paths.enumerated().filter { !$0.element.isEmpty }.map { "<path class=\"v\($0.offset)\" d=\"\($0.element)\"/>" }.joined()
        // The line the bars stand on: grey until there is anything on record, so that the years before do not look like silence.
        let first = (chart.bars.firstIndex { $0 != nil } ?? 0) * 10, bottom = number(chart.height)
        let base = "<path class=\"early\" d=\"M0 \(bottom)h\(first)v1H0z\"/><path d=\"M\(first) \(bottom)H\(chart.bars.count * 10)v1H\(first)z\"/>"
        let lines = chart.januaries.map { "M\($0 * 10) 0V\(number(chart.height))" }.joined()
        let years = chart.years.map { "<span style=\"left:\(number($0.at * 100))%\">\(escapeHTML($0.name))</span>" }.joined()
        return "<div class=\"chart\" role=\"img\" aria-label=\"\(escapeHTML(chart.spoken))\"><h4>\(escapeHTML(chart.title))</h4>"
            + "<div class=\"plot\" title=\"\(escapeHTML(chart.caption))\"><svg viewBox=\"0 0 \(chart.bars.count * 10) \(number(chart.height + 1))\" preserveAspectRatio=\"none\">\(base)"
            + "<path class=\"jan\" d=\"\(lines)\"/>\(bars)</svg></div>"
            + "<div class=\"axis\">\(years)</div><p class=\"sum\">\(escapeHTML(chart.summary))</p><p class=\"cap\">\(escapeHTML(chart.note))</p></div>"
    }

    /// The line on the card, and what "Full biography" under it opens up to: the paragraphs, then the chapters with their dates.
    private static func renderProfileBiography(_ e: [String: Any], card: ClassicKGCard, isPerson: Bool) -> (short: String, story: String) {
        let biography = ClassicKGBiography(given: card.bio, description: stringValue(e["description"]), long: stringValue(e["long_description"]), chapters: extractChapters(e))
        guard !biography.isEmpty else { return (biography.short ?? "", "") }
        let paragraphs = biography.paragraphs.map { part in
            part.label.map { "<div class=\"fhch part\"><p class=\"fhlabel\">\(escapeHTML($0))</p><p class=\"fhbody\">\(escapeHTML(part.text))</p></div>" }
                ?? "<p class=\"part\">\(escapeHTML(part.text))</p>"
        }
        let chapters = biography.chapters.map { chapter in
            let heading = [chapter.when.isEmpty ? "" : "<span class=\"fhperiod\">\(escapeHTML(chapter.when))</span>", escapeHTML(chapter.title)].filter { !$0.isEmpty }
            return "<div class=\"fhch\">" + (heading.isEmpty ? "" : "<p class=\"fhtitle\">\(heading.joined(separator: " "))</p>")
                + chapter.paragraphs.map { "<p class=\"fhbody\">\(escapeHTML($0))</p>" }.joined() + "</div>"
        }
        return (biography.short ?? "", fold(isPerson ? "Full biography" : "Full description", kind: "bio", (paragraphs + chapters).joined()))
    }

    private static func renderProfileFields(_ card: [String: Any]?) -> (current: [ProfileRow], past: [ProfileRow]) {
        guard let card else { return ([], []) }
        var rows: [ProfileRow] = []
        if let bday = stringValue(card["birthday"]), !bday.isEmpty {
            rows.append(ProfileRow(label: "Birthday", html: escapeHTML(dayName(bday))))
        } else if let alts = card["birthday_also"] as? [Any], !alts.isEmpty {
            let formatted = alts.compactMap { stringValue($0) }.map(dayName).map(escapeHTML).joined(separator: " or ")
            if !formatted.isEmpty {
                rows.append(ProfileRow(label: "Birthday", html: "unsure, \(formatted)"))
            }
        }
        for (key, label) in [("allergies", "Allergies"), ("diet", "Diet")] {
            let vals: [String]
            if let single = stringValue(card[key]), !single.isEmpty {
                vals = [single]
            } else {
                vals = stringArray(card[key])
            }
            if !vals.isEmpty {
                rows.append(ProfileRow(label: label, html: escapeHTML(vals.joined(separator: "; "))))
            }
        }

        var pastRows: [ProfileRow] = []

        func formatFieldItem(_ item: [String: Any]) -> String {
            let status = stringValue(item["status"]) ?? ""
            let itemName = stringValue(item["name"]) ?? ""
            let until = stringValue(item["until"]) ?? ""
            let endedBy = stringValue(item["ended_by"]) ?? ""
            let since = stringValue(item["since"]) ?? ""
            let sinceSource = stringValue(item["since_source"]) ?? ""
            let when: String
            if status == "ended" {
                when = (!until.isEmpty && endedBy != "superseded") ? "until \(String(until.prefix(7)))" : "ended"
            } else if status == "planned" {
                when = "planned"
            } else if !since.isEmpty {
                let prefix = (sinceSource == "stated") ? "since" : "by"
                when = "\(prefix) \(String(since.prefix(7)))"
            } else {
                when = ""
            }
            let note = cleanFlag(stringValue(item["note"]) ?? "")
            let unsure = (item["unsure"] as? Bool == true) ? "unsure which is current" : ""
            let bits = [when, note, unsure].filter { !$0.isEmpty }.joined(separator: ", ")
            let metaHTML = bits.isEmpty
                ? ""
                : (status == "planned" ? " (\(escapeHTML(bits)))" : " <span class=\"dim\">(\(escapeHTML(bits)))</span>")
            let labelHTML = escapeHTML(itemName) + metaHTML
            return status == "planned" ? "<span class=\"dim\">\(labelHTML)</span>" : labelHTML
        }

        if let fields = card["fields"] as? [[String: Any]] {
            for field in fields {
                let label = stringValue(field["label"]) ?? ""
                let items = field["items"] as? [[String: Any]] ?? []
                let now = items.filter { stringValue($0["status"]) != "ended" }
                let past = items.filter { stringValue($0["status"]) == "ended" }
                if !now.isEmpty {
                    rows.append(ProfileRow(label: label, html: now.map(formatFieldItem).joined(separator: "; ")))
                }
                if !past.isEmpty {
                    let pastLabel = pastFieldLabels[label] ?? "Past \(label.lowercased())"
                    pastRows.append(ProfileRow(label: pastLabel, html: past.map(formatFieldItem).joined(separator: "; ")))
                }
            }
        }
        return (rows, pastRows)
    }

    private struct TieSlot {
        var when: String
        var name: String
        var flags: Set<String>
        var count: Int
    }

    /// `edges` are the edges of `entity` alone (`edgeIndex`), in the order they came.
    private static func renderProfileTies(
        entity: [String: Any],
        edges: [[String: Any]],
        byID: [String: [String: Any]],
        probe: ClassicKGRenderProbe?
    ) -> (current: [ProfileRow], more: [ProfileRow]) {
        guard let eid = stringValue(entity["id"]) else { return ([], []) }
        var rows: [String: [String: TieSlot]] = [:]
        probe?.tieEdgeVisits += edges.count

        for edge in edges {
            let pred = stringValue(edge["predicate"]) ?? ""
            if cardedPredicates.contains(pred) { continue }
            let s = stringValue(edge["s"]) ?? ""
            let o = stringValue(edge["o"]) ?? ""
            let otherID: String
            let label: String
            if s == eid {
                otherID = o
                label = outgoingTieWords[pred] ?? pred.replacingOccurrences(of: "_", with: " ")
            } else if o == eid {
                otherID = s
                label = incomingTieWords[pred] ?? "← \(pred.replacingOccurrences(of: "_", with: " "))"
            } else {
                continue
            }

            var flags: Set<String> = []
            for rawFlag in stringArray(edge["flags"]) {
                let head = rawFlag.split(separator: "@", maxSplits: 1).first.map(String.init) ?? ""
                let cleaned = cleanFlag(head)
                if !cleaned.isEmpty { flags.insert(cleaned) }
            }
            let status = stringValue(edge["status"]) ?? ""
            if status == "ended" || status == "planned" {
                flags.insert(status)
            }
            let rawFrom = stringValue(edge["from"]) ?? ""
            var when = rawFrom.hasPrefix("2000-01-01") ? "" : String(rawFrom.prefix(7))
            let endedBy = stringValue(edge["ended_by"]) ?? ""
            let rawTo = (endedBy == "superseded") ? "" : (stringValue(edge["to"]) ?? "")
            let endYM = rawTo.hasPrefix("2000-01-01") ? "" : String(rawTo.prefix(7))
            if !when.isEmpty, !endYM.isEmpty, endYM != when {
                when = "\(when)–\(endYM)"
            } else if when.isEmpty, !endYM.isEmpty {
                when = "until \(endYM)"
            }
            let otherName = stringValue(byID[otherID]?["name"]) ?? "?"

            if var slot = rows[label]?[otherID] {
                slot.count += 1
                slot.flags.formUnion(flags)
                if when > slot.when { slot.when = when }
                rows[label, default: [:]][otherID] = slot
            } else {
                rows[label, default: [:]][otherID] = TieSlot(when: when, name: otherName, flags: flags, count: 1)
            }
        }

        let sortedLabels = rows.keys.sorted { lhs, rhs in
            let lWho = (lhs != "Who went") ? 1 : 0
            let rWho = (rhs != "Who went") ? 1 : 0
            if lWho != rWho { return lWho < rWho }
            return lhs < rhs
        }

        var inlineOut: [ProfileRow] = []
        var extraOut: [ProfileRow] = []
        for label in sortedLabels {
            let entries = (rows[label]?.values ?? [:].values).sorted { lhs, rhs in
                if lhs.when != rhs.when { return lhs.when > rhs.when }
                if lhs.count != rhs.count { return lhs.count > rhs.count }
                return lhs.name > rhs.name
            }
            let formatted: [String] = entries.map { slot in
                var meta: [String] = []
                if !slot.when.isEmpty { meta.append(slot.when) }
                if slot.count > 1 { meta.append("×\(slot.count)") }
                meta.append(contentsOf: slot.flags.sorted())
                let metaHTML = meta.isEmpty ? "" : " <span class=\"dim\">(\(escapeHTML(meta.joined(separator: ", "))))</span>"
                return escapeHTML(slot.name) + metaHTML
            }
            let shown = Array(formatted.prefix(6))
            let rest = Array(formatted.dropFirst(6))
            let more = rest.isEmpty ? "" : " <span class=\"dim\">(+\(rest.count) earlier)</span>"
            inlineOut.append(ProfileRow(label: label, html: shown.joined(separator: "; ") + more))
            if !rest.isEmpty {
                extraOut.append(ProfileRow(label: "More \(label.lowercased())", html: rest.joined(separator: "; ")))
            }
        }
        return (inlineOut, extraOut)
    }

    private static func extractChapters(_ e: [String: Any]) -> [LocalGraphChapter] {
        let rawList: [[String: Any]]
        let requireChapterKind: Bool
        if let fh = e["full_history"] as? [[String: Any]] {
            rawList = fh
            requireChapterKind = false
        } else if let ms = e["milestones"] as? [[String: Any]] {
            rawList = ms
            requireChapterKind = true
        } else {
            return []
        }
        return rawList.compactMap { item in
            if requireChapterKind {
                let kind = (stringValue(item["kind"]) ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                guard kind == "chapter" else { return nil }
            }
            let summary = (stringValue(item["summary"]) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            guard !summary.isEmpty else { return nil }
            let period = (stringValue(item["period"]) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let title = (stringValue(item["title"]) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            return LocalGraphChapter(period: period, title: title, summary: summary)
        }
    }

    private static func renderProfileSummaries(_ e: [String: Any]) -> String {
        let rows = ((e["summaries"] as? [[String: Any]]) ?? []).filter { item in
            !(stringValue(item["text"]) ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        guard !rows.isEmpty else { return "" }
        let label = (stringValue(e["identity"]) == "owner") ? "Your months and years"
            : (stringValue(e["type"]) ?? "").uppercased() == "GROUP" ? "Months in this chat" : "Months with you"
        let sorted = rows.sorted { lhs, rhs in
            (stringValue(lhs["period"]) ?? "") > (stringValue(rhs["period"]) ?? "")
        }
        var yearOrder: [String] = []
        var byYear: [String: [[String: Any]]] = [:]
        for item in sorted {
            let p = (stringValue(item["period"]) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let yearKey = (p.count >= 4 && p.prefix(4).allSatisfy { $0.isNumber }) ? String(p.prefix(4)) : "Other"
            if byYear[yearKey] == nil { yearOrder.append(yearKey) }
            byYear[yearKey, default: []].append(item)
        }
        let body = yearOrder.map { yearKey in
            let entries = byYear[yearKey] ?? []
            let items = entries.map { item in
                let rawTitle = stringValue(item["period"]) ?? stringValue(item["kind"]) ?? ""
                let suffix = (stringValue(item["kind"]) == "year") ? " · the year" : ""
                let text = stringValue(item["text"]) ?? ""
                return "<details><summary>\(escapeHTML(rawTitle))\(suffix)</summary><p>\(escapeHTML(text))</p></details>"
            }.joined()
            let showHeading = yearOrder.count > 1 || yearKey != "Other"
            let headHTML = showHeading
                ? "<div class=\"sumyr\">\(escapeHTML(yearKey)) <span class=\"dim\">(\(entries.count))</span></div>"
                : ""
            return "\(headHTML)\(items)"
        }.joined()
        return fold(label, count: rows.count, kind: "sums", body)
    }

    // MARK: - Escaping & Value Helpers

    public static func escapeHTML(_ value: String) -> String {
        // Most words have nothing to escape, and looking at bytes is much quicker than at characters.
        guard value.utf8.contains(where: { $0 == 0x26 || $0 == 0x3C || $0 == 0x3E || $0 == 0x22 || $0 == 0x27 }) else { return value }
        var out = ""
        out.reserveCapacity(value.utf8.count)
        // By scalar and not by character: a quote with a combining accent after it is one character to Swift, and still a quote to the page.
        for scalar in value.unicodeScalars {
            switch scalar {
            case "&": out += "&amp;"
            case "<": out += "&lt;"
            case ">": out += "&gt;"
            case "\"": out += "&quot;"
            case "'": out += "&#39;"
            default: out.unicodeScalars.append(scalar)
            }
        }
        return out
    }

    /// Serializes a JSON container safely for embedding inside `<script>...</script>`:
    /// escapes `</`, `<!--`, U+2028, and U+2029 so embedded user data can never terminate the script element
    /// or break JavaScript string/line parsing.
    public static func safeScriptJSON(_ object: Any) -> String? {
        guard JSONSerialization.isValidJSONObject(object),
              let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes]),
              let raw = String(data: data, encoding: .utf8) else {
            return nil
        }
        return escapeForInlineScript(raw)
    }

    /// Serializes a JSON container for a `<script type="application/json">` data block, which the page reads with `JSON.parse`: every `<` becomes
    /// `\u003c` (so nothing in the data can close the block or open an HTML comment inside it) and U+2028 / U+2029 become their JSON escapes.
    /// `JSON.parse` of the block's text gives back exactly the original data.
    public static func safeDataBlockJSON(_ object: Any) -> String? {
        guard JSONSerialization.isValidJSONObject(object),
              let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes]),
              let raw = String(data: data, encoding: .utf8) else {
            return nil
        }
        // Literal: an ordinary search passes over a "<" that has a combining accent after it.
        return raw
            .replacingOccurrences(of: "<", with: "\\u003c", options: .literal)
            .replacingOccurrences(of: "\u{2028}", with: "\\u2028", options: .literal)
            .replacingOccurrences(of: "\u{2029}", with: "\\u2029", options: .literal)
    }

    public static func escapeForInlineScript(_ rawJSON: String) -> String {
        rawJSON
            .replacingOccurrences(of: "</", with: "<\\/", options: .literal)
            .replacingOccurrences(of: "<!--", with: "<\\!--", options: .literal)
            .replacingOccurrences(of: "\u{2028}", with: "\\u2028", options: .literal)
            .replacingOccurrences(of: "\u{2029}", with: "\\u2029", options: .literal)
    }

    private static func safeRelativeHref(_ href: String?) -> String? {
        guard let href else { return nil }
        let s = href.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty,
              !s.hasPrefix("//"),
              !s.contains("\\"),
              !s.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) else {
            return nil
        }
        if s.range(of: #"^[a-zA-Z][a-zA-Z0-9+.-]*:"#, options: .regularExpression) != nil {
            return nil
        }
        return s
    }

    private static func dayName(_ value: String) -> String {
        let parts = value.split(separator: "-")
        guard parts.count == 2,
              parts[0].count == 2, parts[1].count == 2,
              let month = Int(parts[0]), let day = Int(parts[1]),
              (1...12).contains(month), (1...31).contains(day) else {
            return value
        }
        return "\(monthNames[month - 1]) \(day)"
    }

    private static func cleanFlag(_ value: String) -> String {
        let s = value.replacingOccurrences(of: "_", with: " ").trimmingCharacters(in: .whitespacesAndNewlines)
        return (s == "not shown" || s == "not confirmed") ? "unconfirmed" : s
    }

    private static func distinctAliases(name: String, rawNames: [String]) -> [String] {
        let base = name.lowercased().split(whereSeparator: \.isWhitespace).joined(separator: " ")
        var seen: Set<String> = [base]
        var out: [String] = []
        for cand in rawNames {
            let trimmed = cand.trimmingCharacters(in: .whitespacesAndNewlines)
            let norm = trimmed.lowercased().split(whereSeparator: \.isWhitespace).joined(separator: " ")
            if !norm.isEmpty, seen.insert(norm).inserted {
                out.append(trimmed)
            }
        }
        return out
    }

    private static func countWord(_ n: Int, _ word: String) -> String {
        n == 1 ? "1 \(word)" : "\(n) \(word)s"
    }

    private static func stringValue(_ raw: Any?) -> String? {
        if let s = raw as? String { return s }
        return nil
    }

    private static func stringArray(_ raw: Any?) -> [String] {
        guard let arr = raw as? [Any] else { return [] }
        return arr.compactMap { ($0 as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
    }

    private static func intValue(_ raw: Any?) -> Int? {
        if let i = raw as? Int { return i }
        if let n = raw as? NSNumber { return n.intValue }
        return nil
    }

    private static func doubleValue(_ raw: Any?) -> Double? {
        if let d = raw as? Double { return d }
        if let n = raw as? NSNumber { return n.doubleValue }
        return nil
    }

    // MARK: - Embedded Graph & Profiles Assets

    private static let graphCSS = #"""
:root{color-scheme:light;--surface:#ffffff;--wash:#f3f3f3;--text:#111111;--muted:#5f5f5f;--line:#dedede;--edge:#b5b5b5;--hot:#c23c00;--orange:#ff5a1f;--mono:"Martian Mono",ui-monospace,SFMono-Regular,Menlo,monospace}
*{box-sizing:border-box}
html,body{height:100%;margin:0;background:var(--surface);color:var(--text);font:400 12px/1.6 var(--mono);font-stretch:87%;-webkit-font-smoothing:antialiased}
body{display:flex;flex-direction:column;overflow:hidden}
button,input,select{font:inherit;font-stretch:inherit;color:inherit;border-radius:0;margin:0}
:focus{outline:none}
:focus-visible{outline:2px solid var(--hot);outline-offset:3px}
[hidden]{display:none!important}
#head{flex:0 0 auto;background:var(--surface);border-bottom:1px solid var(--line);z-index:8}
#about:empty{display:none}
#about{padding:12px 16px;border-bottom:1px solid var(--line)}
#about .vname{font-size:18px;line-height:1.2;font-stretch:75%;letter-spacing:-.045em;margin-bottom:6px}
#about .versions{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:6px}
#about .versions a{padding:4px 10px;border:1px solid var(--text);color:var(--text);background:var(--surface);text-decoration:none}
#about .versions a.here{background:var(--text);color:#fff}
#about summary{color:var(--muted)}
#about .cols{display:grid;grid-template-columns:repeat(3,1fr);gap:6px 24px}
#about h3{font-size:12px;color:var(--muted);margin:10px 0 4px;font-weight:400}
#about ul{margin:0;padding-left:16px}#about li{margin:2px 0}
@media (max-width:900px){#about .cols{grid-template-columns:1fr}}

#top{display:flex;flex-wrap:wrap;gap:8px 10px;align-items:center;padding:10px 12px;background:var(--surface)}
#top h1{position:absolute;width:1px;height:1px;margin:-1px;padding:0;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap}
#q{-webkit-appearance:none;appearance:none;padding:0 10px;border:1px solid var(--text);background:var(--surface);color:var(--text);width:min(240px,100%);min-width:140px;flex:1 1 160px;max-width:260px;height:32px}
#q::placeholder{color:var(--muted);opacity:1}
#q:focus{outline:2px solid var(--hot);outline-offset:-2px}
#focusSwitch{display:inline-flex;border:1px solid var(--text);background:var(--surface);flex:0 0 auto}
#focusSwitch button{border:0;background:transparent;color:var(--text);font-weight:500;padding:0 12px;height:30px;cursor:pointer;white-space:nowrap}
#focusSwitch button.on{background:var(--text);color:#fff}
#focusSwitch button:hover:not(.on){background:var(--wash)}
#filterToggle,#rest,#dedup{display:inline-flex;align-items:center;padding:0 12px;height:32px;border:1px solid var(--text);background:var(--surface);color:var(--text);font-weight:500;cursor:pointer;white-space:nowrap}
#filterToggle:hover,#filterToggle.open,#rest:hover,#dedup:hover{background:var(--text);color:#fff}
#count{color:var(--muted);margin-left:auto;white-space:nowrap}
#top>label,#top>#legend,#top>span.dim:not(#count){display:none}
#filterDrawer{padding:14px 12px;border-top:1px solid var(--line);background:var(--surface);display:flex;flex-direction:column;gap:12px}
#filterDrawer[hidden]{display:none!important}
#filterDrawer .drawerRow{display:flex;flex-wrap:wrap;gap:10px 18px;align-items:center}
#filterDrawer .legendNote{font-size:11px;color:var(--muted);line-height:1.6;margin:0}
#filterDrawer label.dim{display:inline-flex;align-items:center;gap:8px;color:var(--text);cursor:pointer}
input[type=checkbox]{-webkit-appearance:none;appearance:none;flex:none;position:relative;width:16px;height:16px;border:1.4px solid var(--text);background:var(--surface);cursor:pointer}
input[type=checkbox]:checked{background:var(--orange)}
input[type=checkbox]:checked::after{content:"";position:absolute;left:4px;top:1px;width:4px;height:8px;border:solid var(--text);border-width:0 1.8px 1.8px 0;transform:rotate(45deg)}
#filterDrawer select{padding:0 28px 0 10px;height:32px;-webkit-appearance:none;appearance:none;border:1px solid var(--text);background:linear-gradient(45deg,transparent 50%,var(--text) 50%) calc(100% - 14px) 55%/5px 5px no-repeat,linear-gradient(135deg,var(--text) 50%,transparent 50%) calc(100% - 9px) 55%/5px 5px no-repeat,var(--surface);color:var(--text);cursor:pointer}
#legend{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.chip{display:inline-flex;align-items:center;gap:8px;height:32px;padding:0 10px;border:1px solid var(--text);background:var(--surface);color:var(--text);cursor:pointer;user-select:none}
.chip:hover{background:var(--wash)}
.chip.off{border-color:var(--line);background:var(--wash);color:var(--muted);text-decoration:line-through}
.chip.off .dot *{fill:none}
.dot{width:12px;height:12px;display:inline-block;flex:0 0 auto;overflow:visible}
.dot *{fill:var(--text);stroke:var(--text);stroke-width:.16}

#wrap{display:flex;flex:1 1 auto;min-height:0;position:relative;overflow:hidden;background:var(--surface)}
#stage{flex:1 1 auto;position:relative;min-width:0;min-height:0;overflow:hidden;background:var(--surface)}
canvas{display:block;width:100%;height:100%;cursor:grab}
canvas:active{cursor:grabbing}
.kept #head,.kept #filterDrawer{display:none}
#stageTop{position:absolute;top:12px;left:12px;right:12px;z-index:6;display:flex;flex-wrap:wrap;align-items:center;gap:8px;pointer-events:none}
#stageTop>*{pointer-events:auto}
#back,#sideToggle,#sideClose,#side .clusterBtn{display:inline-flex;align-items:center;height:32px;padding:0 12px;border:1px solid var(--text);background:var(--surface);color:var(--text);font-weight:500;cursor:pointer}
#back:hover,#sideToggle:hover,#sideClose:hover,#side .clusterBtn:hover{background:var(--text);color:#fff}
#overviewChip{padding:5px 0;background:var(--surface);color:var(--muted);font-size:11px}
#crumbBar{display:inline-flex;align-items:center;flex-wrap:wrap;gap:4px;min-height:32px;padding:2px 8px;border:1px solid var(--line);background:var(--surface);color:var(--muted);max-width:min(620px,100%)}
#crumbBar button{border:0;background:transparent;color:var(--text);padding:1px 4px;cursor:pointer;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;text-decoration:underline;text-underline-offset:4px;text-decoration-thickness:1px}
#crumbBar button:hover{color:var(--hot)}
#crumbBar span.sep{color:var(--muted);user-select:none}
#crumbBar span.cur{color:var(--text);font-weight:600;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;padding:1px 4px}
#side .clusterBtn{margin:4px 0 14px}
#side .clusterBtn.on{background:var(--text);color:#fff}
#zoomBar{position:absolute;right:12px;bottom:12px;z-index:6;display:inline-flex;border:1px solid var(--text);background:var(--surface)}
#zoomBar button{border:0;background:transparent;color:var(--text);min-width:32px;height:32px;padding:0 9px;font-weight:500;cursor:pointer;border-right:1px solid var(--text)}
#zoomBar button:last-child{border-right:0}
#zoomBar button:hover{background:var(--text);color:#fff}
#privacyChip{position:absolute;left:12px;bottom:12px;z-index:5;padding:3px 0;background:var(--surface);color:var(--muted);font-size:11px;pointer-events:none}
#tip{position:absolute;pointer-events:none;z-index:7;background:var(--surface);border:1px solid var(--text);padding:6px 10px;font-size:11px;line-height:1.5;color:var(--text);display:none;max-width:280px;white-space:normal}
#sideToggle{position:absolute;top:12px;right:12px;z-index:6}
#side{width:clamp(300px,32vw,400px);flex:0 0 auto;border-left:1px solid var(--line);background:var(--surface);padding:22px 22px 28px;overflow:auto;color:var(--text)}
#sideHead{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:14px}
#wrap.narrow #side{position:absolute;top:10px;right:10px;bottom:56px;width:min(372px,calc(100% - 20px));max-width:100%;border:1.4px solid var(--text);z-index:9}
#wrap.narrow:not(.sideOpen) #side{display:none}
/* The panel would cut it in two; closing the panel brings it back. */
#wrap.tight.sideOpen #back{display:none}
#wrap.narrow.sideOpen #privacyChip{display:none}
#wrap:not(.narrow) #sideHead,#wrap:not(.narrow) #sideClose,#wrap:not(.narrow) #sideToggle{display:none}

#side h2{font-size:30px;font-weight:600;line-height:1.08;font-stretch:75%;letter-spacing:-.045em;margin:0 0 8px;overflow-wrap:anywhere}
#side .type{color:var(--muted);display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:14px}
#side .lead{font-size:14px;font-weight:500;line-height:1.55;margin:12px 0 14px}
#side .cardbox{border-top:1px solid var(--line);padding:9px 0 3px;margin:14px 0 0}
#side p{margin:8px 0}
#side .cardbox p,#side details.sum>p:not(.dim){margin:0;padding:4px 0 4px 104px;text-indent:-104px}
#side .cardbox p b,#side details.sum>p:not(.dim)>b{display:inline-block;width:104px;margin-right:-1ch;padding-right:8px;text-indent:0;vertical-align:top;font-weight:400;color:var(--muted)}
#side details.sum[data-p]>p{padding-left:0!important;text-indent:0!important}
#side .bio{border-top:1px solid var(--line);padding-top:6px;margin-top:14px}
#side .bio p b{display:block;font-weight:400;color:var(--muted)}
#side h3.sec{font-size:12px;font-weight:400;color:var(--muted);border-top:1px solid var(--line);padding-top:12px;margin:14px 0 4px}
summary{list-style:none;cursor:pointer;display:flex;align-items:baseline;gap:10px}
summary::-webkit-details-marker{display:none}
summary::before{content:"";flex:none;width:8px;height:8px;border:1px solid var(--muted);background:var(--surface)}
details[open]>summary::before{background:var(--orange);border-color:var(--orange)}
summary:hover{color:var(--hot)!important}
#side details.fullhist{margin:14px 0 0;border-top:1px solid var(--line);padding:12px 0 4px}
#side details.fullhist>summary.sec{color:var(--muted)}
#side .fhch{margin:0;padding:12px 0;border-bottom:1px solid var(--line)}
#side .fhch:last-child{border-bottom:0;padding-bottom:4px}
#side .fhperiod{font-weight:400}
#side .fhtitle{margin:0;font-size:13px;font-weight:600}
#side .fhch p.fhbody{margin:4px 0 0}
#side .sumyr{margin:12px 0 2px;font-weight:600}
#side .sumyr .dim{font-weight:400}
#side details.sum{padding:10px 0;border-top:1px solid var(--line)}
#side details.sum summary{color:var(--text)}
#side details.sum[open] summary{margin-bottom:6px}
#side ul{list-style:none;padding:0;margin:0}
#side li{padding:9px 0;border-top:1px solid var(--line)}
#side li:first-child{border-top:0}
#side li b{font-weight:500}
#side a{color:var(--text);cursor:pointer;text-decoration:underline;text-underline-offset:4px;text-decoration-thickness:1px}
#side a:hover{color:var(--hot)}
#side .emptyHint{color:var(--muted)}
#side .emptyTitle{font-size:22px;font-weight:400;line-height:1.15;font-stretch:75%;letter-spacing:-.045em;margin:0 0 10px}
.dim{color:var(--muted)}
.tag{margin-left:8px;color:var(--muted)}
body>details{flex:0 0 auto;border-top:1px solid var(--line);background:var(--surface);padding:9px 12px;max-height:38vh;overflow:auto}
table{border-collapse:collapse;width:100%;margin-top:8px;font-size:11px}
td,th{border-bottom:1px solid var(--line);padding:6px 10px 6px 0;text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:400}
"""#

    private static let graphJS = #"""
const dark=()=>!matchMedia('(prefers-color-scheme: light)').matches, css=n=>getComputedStyle(document.documentElement).getPropertyValue(n).trim();
let PAL=dark()?DARK:LIGHT;const TIDX=new Map();TYPES.forEach((t,i)=>{if(!TIDX.has(t))TIDX.set(t,i)});
const color=t=>PAL[TIDX.has(t)?TIDX.get(t):0];
//The look: white, ink and one orange (a fill, never text). A node's kind is its shape (the corners below, in units of its radius; a person, or an unknown kind, is a disc); its state is how the shape is drawn.
const ORANGE='#ff5a1f',MONO='"Martian Mono",ui-monospace,Menlo,monospace',turn=(n,r,a)=>Array.from({length:n},(_,k)=>{const t=(a+360*k/n)*Math.PI/180,q=typeof r==='number'?r:r[k%r.length];return [q*Math.cos(t),q*Math.sin(t)]});
const MARKS={PLACE:turn(4,1.2,-90),ORG:turn(4,1.24,45),SCHOOL:turn(3,1.36,-90),GROUP:turn(6,1.1,0),EVENT:turn(10,[1.36,.6],-90),ACTIVITY:[[-.42,-1.15],[.42,-1.15],[.42,-.42],[1.15,-.42],[1.15,.42],[.42,.42],[.42,1.15],[-.42,1.15],[-.42,.42],[-1.15,.42],[-1.15,-.42],[-.42,-.42]],ITEM:turn(3,1.36,90)};
const markPath=(t,x,y,r)=>{const m=MARKS[t];ctx.beginPath();if(!m){ctx.arc(x,y,r,0,6.2832);return}m.forEach((p,k)=>k?ctx.lineTo(x+p[0]*r,y+p[1]*r):ctx.moveTo(x+p[0]*r,y+p[1]*r));ctx.closePath()};
const glyph=t=>'<svg class="dot" viewBox="-1.36 -1.36 2.72 2.72" aria-hidden="true">'+(MARKS[t]?'<polygon points="'+MARKS[t].map(p=>p[0].toFixed(2)+','+p[1].toFixed(2)).join(' ')+'"/>':'<circle r="1"/>')+'</svg>';
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const safeHref=u=>{const s=String(u??'').trim();if(!s||/[\x00-\x1f\x7f\\]/.test(s)||s.startsWith('//')||/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(s))return '#';return s};
const labelLine=d=>{const m=/^([A-Z][A-Za-z' ]{1,28}:)(.*)$/.exec(String(d??''));return m?'<b>'+esc(m[1])+'</b>'+esc(m[2]):esc(d??'')};
const nodes=(DATA.entities||[]).map((e,i)=>({...e,i,deg:0,x:0,y:0,vx:0,vy:0,name:e.name||'',type:e.type||'',kind:e.kind||(['owner','contact'].includes(e.identity)?'key':'shared'),attached_to:e.attached_to||[],names:e.names||[],descriptions:e.descriptions||[]})), byId=new Map(nodes.map(n=>[n.id,n]));
const links=(DATA.edges||[]).filter(f=>byId.has(f.s)&&byId.has(f.o)).map(f=>({...f,flags:f.flags||[],from:f.from||'',to:f.to||'',status:f.status||'',started_on:f.started_on||'',started_on_source:f.started_on_source||'',ended_on:f.ended_on||'',ended_by:f.ended_by||'',a:byId.get(f.s),b:byId.get(f.o)}));
links.forEach(l=>{l.a.deg++;l.b.deg++});
const homes=[];nodes.forEach(n=>{const c=n.attached_to.map(id=>byId.get(id)).find(x=>x&&x!==n);if(c){n.home=c;(c.locals=c.locals||[]).push(n);homes.push({a:n,b:c})}});
nodes.forEach(n=>{n.w=1+0.6*Math.sqrt(n.locals?n.locals.length:0);if(n.locals)n.R=40+5*Math.sqrt(n.locals.length)});
const hubs=nodes.filter(n=>n.locals);
const owner=nodes.find(n=>n.identity==='owner')||nodes.slice().sort((a,b)=>b.deg-a.deg)[0]||null;
//What the app asked to keep (`keep`, below); null is everything.
let kept=null;
//How far a node's mark reaches from its middle, with its outer line: a name goes beside all of it.
const SPAN=new Map(Object.entries(MARKS).map(([t,m])=>[t,Math.max(...m.flat().map(Math.abs))]));
const reach=n=>(radius(n)+(!kept&&n.kind==='key'?3.5:0))*(SPAN.get(n.type)||1)+1;
//In a kept drawing the marks shrink with it, or a thing would cover its own people.
const radius=n=>kept?(kept.hubs.has(n)?hubSize(kept.hubs.get(n)):7)*Math.max(.35,Math.min(1,scale*1.15)):n===owner?13:(n.kind==='key'?6:n.kind==='local'?3.5:4)+Math.sqrt(n.deg)*2.2;
nodes.slice().sort((a,b)=>(b.pagerank||0)-(a.pagerank||0)||b.deg-a.deg).forEach((n,k)=>{const r=30*Math.sqrt(k),t=k*2.39996;n.x=r*Math.cos(t);n.y=r*Math.sin(t)});
//LAYOUT-BEGIN The force layout, in typed arrays. It does the same arithmetic in the same order as the all-pairs loop it replaced, so every position and velocity is bit-for-bit equal
//(ClassicKGPageTests runs the old and the new page side by side). Repulsion reaches 800 only (a pair with d2>640000 adds nothing), and a node's partners are added in ascending index order:
//the pairs that can matter are found with a grid (see buildPairs) instead of looking at every pair.
const TICKS=420,LN=nodes.length,LX=new Float64Array(LN),LY=new Float64Array(LN),LVX=new Float64Array(LN),LVY=new Float64Array(LN),LW=new Float64Array(LN),LR=new Float64Array(LN),LBK=new Float64Array(LN),LH=new Int32Array(LN),LOWN=owner?owner.i:-1;
const LHUB=Int32Array.from(hubs,c=>c.i),LLA=Int32Array.from(links,l=>l.a.i),LLB=Int32Array.from(links,l=>l.b.i),LLW=new Float64Array(links.length),LLO=new Float64Array(links.length),LHA=Int32Array.from(homes,l=>l.a.i),LHB=Int32Array.from(homes,l=>l.b.i),LHW=new Float64Array(homes.length);
nodes.forEach((n,i)=>{LW[i]=n.w;LR[i]=n.R||radius(n);LBK[i]=i===LOWN?1:0.25;LH[i]=n.home?n.home.i:-1});
links.forEach((l,k)=>{LLW[k]=95+9*Math.min(l.a.deg,l.b.deg,12);LLO[k]=((l.a.home&&l.a.home!==l.b&&l.a.home!==l.b.home)||(l.b.home&&l.b.home!==l.a&&l.b.home!==l.a.home))?0.1:1});
homes.forEach((l,k)=>{LHW[k]=26+5*Math.sqrt(l.b.locals.length)});
let gValid=false,gOff=false,gCell=new Int32Array(LN),gBX=new Float64Array(LN),gBY=new Float64Array(LN),gCnt=new Int32Array(LN+1),gBits=new Int32Array(0),gNear=new Int32Array(0),gUsed=new Uint8Array(0),gNb=new Int32Array(9*LN+16),gNbStart=new Int32Array(64),gNbPos=new Int32Array(LN),gList=new Int32Array(1024);
function layoutBegin(){for(let i=0;i<LN;i++){const n=nodes[i];LX[i]=n.x;LY[i]=n.y;LVX[i]=0;LVY[i]=0}gValid=false}
function layoutWrite(final){for(let i=0;i<LN;i++){const n=nodes[i];n.x=LX[i];n.y=LY[i];if(final){n.vx=LVX[i];n.vy=LVY[i]}}}
//Pair lists: every pair i<j within 1000 (the 800 cutoff plus a 200 margin) is listed under i in ascending j, with j stored as ~j when the two share a home.
//A list stays valid while no node has moved 99.5 (two nodes can close by at most twice that, and 2*99.5 is under the margin); then it is built again. Each tick still tests d2>640000 itself,
//so the pairs it adds are exactly the old loop's, in the same order. Built from a grid of 1000-wide cells: each cell keeps a bit per node, a cell's 3x3 neighbourhood is the OR of its neighbours' bits, read off
//as an ascending list of nodes; a node's candidates are the part of its cell's list after its own place, so they come in ascending order.
function buildPairs(){
  let x0=Infinity,x1=-Infinity,y0=Infinity,y1=-Infinity;
  for(let i=0;i<LN;i++){const x=LX[i],y=LY[i];if(x-x!==0||y-y!==0)return false;if(x<x0)x0=x;if(x>x1)x1=x;if(y<y0)y0=y;if(y>y1)y1=y}
  if(!(x1>=x0&&y1>=y0&&x1-x0<1e12&&y1-y0<1e12))return false;
  let cs=1000;const w=x1-x0,h=y1-y0;while((Math.floor(w/cs)+1)*(Math.floor(h/cs)+1)>(LN>>1)+64)cs*=2;
  const gw=Math.floor(w/cs)+1,gh=Math.floor(h/cs)+1,nc=gw*gh,W=(LN+31)>>>5;
  if(gBits.length<nc*W){gBits=new Int32Array(nc*W);gNear=new Int32Array(nc*W)}
  if(gUsed.length<nc){gUsed=new Uint8Array(nc);gNbStart=new Int32Array(nc+1)}
  gBits.fill(0,0,nc*W);gNear.fill(0,0,nc*W);gUsed.fill(0,0,nc);
  for(let i=0;i<LN;i++){const c=Math.floor((LY[i]-y0)/cs)*gw+Math.floor((LX[i]-x0)/cs);gCell[i]=c;gUsed[c]=1;gBits[c*W+(i>>>5)]|=1<<(i&31)}
  for(let cy=0;cy<gh;cy++)for(let cx=0;cx<gw;cx++){const c=cy*gw+cx;if(!gUsed[c])continue;const o=c*W;
    for(let yy=cy>0?cy-1:0,ye=cy<gh-1?cy+1:gh-1;yy<=ye;yy++)for(let xx=cx>0?cx-1:0,xe=cx<gw-1?cx+1:gw-1;xx<=xe;xx++){const nb=yy*gw+xx;if(!gUsed[nb])continue;const m=nb*W;for(let k=0;k<W;k++)gNear[o+k]|=gBits[m+k]}}
  for(let c=0,nb=0;c<=nc;c++){gNbStart[c]=nb;if(c<nc&&gUsed[c]){const o=c*W;
    for(let k=0;k<W;k++){let bits=gNear[o+k];while(bits!==0){const low=bits&-bits,j=(k<<5)+31-Math.clz32(low);bits^=low;if(gCell[j]===c)gNbPos[j]=nb;gNb[nb++]=j}}}}
  let pos=0;
  for(let i=0;i<LN;i++){gCnt[i]=pos;const c=gCell[i],pe=gNbStart[c+1];
    if(gList.length<pos+pe-gNbPos[i]){const bigger=new Int32Array(Math.max(gList.length*2,pos+pe-gNbPos[i]+1024));bigger.set(gList.subarray(0,pos));gList=bigger}
    const xi=LX[i],yi=LY[i],hi=LH[i];
    for(let p=gNbPos[i]+1;p<pe;p++){const j=gNb[p],dx=xi-LX[j],dy=yi-LY[j];if(dx*dx+dy*dy+0.01>1000000)continue;
      gList[pos++]=(hi===j||LH[j]===i||(hi>=0&&hi===LH[j]))?~j:j}
    if(pos>32000000){gOff=true;return false}}
  gCnt[LN]=pos;gBX.set(LX);gBY.set(LY);gValid=true;return true}
//Plain all-pairs repulsion: used for a tick whose positions are not finite numbers, and when the lists would be too large.
function repelAll(alpha){
  const base=6500*alpha;
  for(let i=0;i<LN;i++){const xi=LX[i],yi=LY[i],wi=LW[i],hi=LH[i];let vx=LVX[i],vy=LVY[i];
    for(let j=i+1;j<LN;j++){let dx=xi-LX[j],dy=yi-LY[j];const d2=dx*dx+dy*dy+0.01;if(d2>640000)continue;
      const f=base/d2*((hi===j||LH[j]===i||(hi>=0&&hi===LH[j]))?0.3:Math.max(wi,LW[j])),d=Math.sqrt(d2);
      dx/=d;dy/=d;vx+=dx*f;vy+=dy*f;LVX[j]-=dx*f;LVY[j]-=dy*f}
    LVX[i]=vx;LVY[i]=vy}}
function repel(alpha){
  if(gOff){repelAll(alpha);return}
  if(gValid){for(let i=0;i<LN;i++){const dx=LX[i]-gBX[i],dy=LY[i]-gBY[i];if(!(dx*dx+dy*dy<9900)){gValid=false;break}}}
  if(!gValid&&!buildPairs()){repelAll(alpha);return}
  const base=6500*alpha;
  for(let i=0,q=0;i<LN;i++){const qe=gCnt[i+1],xi=LX[i],yi=LY[i],wi=LW[i];let vx=LVX[i],vy=LVY[i];
    for(;q<qe;q++){let j=gList[q],own=false;if(j<0){j=~j;own=true}let dx=xi-LX[j],dy=yi-LY[j];const d2=dx*dx+dy*dy+0.01;if(d2>640000)continue;
      const wj=LW[j],f=base/d2*(own?0.3:wi>wj?wi:wj),d=Math.sqrt(d2);
      dx/=d;dy/=d;const fx=dx*f,fy=dy*f;vx+=fx;vy+=fy;LVX[j]-=fx;LVY[j]-=fy}
    LVX[i]=vx;LVY[i]=vy}}
function tick(alpha){
  repel(alpha);
  for(let k=0;k<LLA.length;k++){const a=LLA[k],b=LLB[k];let dx=LX[b]-LX[a],dy=LY[b]-LY[a],d=Math.sqrt(dx*dx+dy*dy)+0.01;
    const f=(d-LLW[k])*0.04*alpha*LLO[k];dx/=d;dy/=d;LVX[a]+=dx*f;LVY[a]+=dy*f;LVX[b]-=dx*f;LVY[b]-=dy*f}
  for(let k=0;k<LHA.length;k++){const a=LHA[k],b=LHB[k];let dx=LX[b]-LX[a],dy=LY[b]-LY[a],d=Math.sqrt(dx*dx+dy*dy)+0.01;
    const f=(d-LHW[k])*0.25*alpha;dx/=d;dy/=d;LVX[a]+=dx*f;LVY[a]+=dy*f;LVX[b]-=dx*f*0.1;LVY[b]-=dy*f*0.1}
  //A hub pushes away what is not its own. |dx|>=rs already means no gap (d>=|dx|), so those skip the square root.
  for(let h=0;h<LHUB.length;h++){const c=LHUB[h],cx=LX[c],cy=LY[c],cr=LR[c];
    for(let n=0;n<LN;n++){if(n===c||LH[n]===c)continue;let dx=LX[n]-cx,dy=LY[n]-cy;const rs=cr+LR[n]+8;if(dx>=rs||dx<=-rs)continue;
      const d=Math.sqrt(dx*dx+dy*dy)+0.01,gap=rs-d;if(gap<=0)continue;
      const f=gap*0.3*alpha,back=LBK[n];dx/=d;dy/=d;LVX[n]+=dx*f;LVY[n]+=dy*f;LVX[c]-=dx*f*back;LVY[c]-=dy*f*back}}
  for(let i=0;i<LN;i++){LVX[i]-=LX[i]*0.012*alpha;LVY[i]-=LY[i]*0.012*alpha;
    if(i===LOWN){LVX[i]=LVY[i]=0;LX[i]=LY[i]=0;continue}
    LX[i]+=LVX[i]=Math.max(-40,Math.min(40,LVX[i]*0.82));LY[i]+=LVY[i]=Math.max(-40,Math.min(40,LVY[i]*0.82))}}
const layoutTick=k=>tick(Math.max(0.05,1-k/TICKS));
function settle(){const shift=(n,dx,dy)=>{n.x+=dx;n.y+=dy;(n.locals||[]).forEach(m=>{m.x+=dx;m.y+=dy})};
  for(const l of homes){const c=l.b,n=l.a,dx=n.x-c.x,dy=n.y-c.y,d=Math.sqrt(dx*dx+dy*dy)+0.01,most=c.R-radius(n)-5;if(d>most){n.x=c.x+dx/d*most;n.y=c.y+dy/d*most}}
  for(let k=0;k<80;k++){let moved=0;for(const c of hubs)for(const n of nodes){if(n===c||n.home)continue;let dx=n.x-c.x,dy=n.y-c.y,d=Math.sqrt(dx*dx+dy*dy);
      if(d<0.01){dx=1;dy=0;d=1}const gap=c.R+(n.R||radius(n))+8-d;if(gap<=0)continue;dx=dx/d*gap;dy=dy/d*gap;moved++;
      if(n===owner)shift(c,-dx,-dy);else if(n.locals){shift(n,dx/2,dy/2);if(c!==owner)shift(c,-dx/2,-dy/2)}else shift(n,dx,dy)}
    if(!moved)break}}
function layoutEnd(){layoutWrite(true);settle()}
function layoutSync(){layoutBegin();for(let k=0;k<TICKS;k++)layoutTick(k);layoutEnd()}
//LAYOUT-END
const cv=document.getElementById('c'),ctx=cv.getContext('2d'),tip=document.getElementById('tip'),side=document.getElementById('side');
const hasDOM=typeof document.body!=='undefined'&&document.body!=null;
const head=document.getElementById('head'),headH=()=>document.documentElement.style.setProperty('--head',(head?head.offsetHeight:54)+'px');
const wrapEl=document.getElementById('wrap'),stageEl=document.getElementById('stage'),topEl=document.getElementById('top');
let W=0,H=0,scale=1,ox=0,oy=0,sel=null,hover=null,hideRest=false,off=new Set(),allLabels=false,query='',laying=LN>0,laid=0,touched=false;
const CORE_HUB_LIMIT=18,OVERVIEW_THRESHOLD=40;
let focusMode=LN>OVERVIEW_THRESHOLD?'core':'all',sideOpen=false,drawerOpen=false,isNarrow=false;
const expandedIds=new Set(),focusTrail=[];
const edgeMsgCount=new Map();
links.forEach(l=>{const k1=l.a.id+'\u001f'+l.b.id,k2=l.b.id+'\u001f'+l.a.id,m=Number(l.messages||0);edgeMsgCount.set(k1,(edgeMsgCount.get(k1)||0)+m);edgeMsgCount.set(k2,(edgeMsgCount.get(k2)||0)+m)});
const coreSet=new Set();
if(owner)coreSet.add(owner);
const coreCandidates=nodes.filter(n=>n!==owner&&(n.identity==='contact'||n.kind==='key')).sort((a,b)=>b.deg-a.deg||(b.pagerank||0)-(a.pagerank||0));
coreCandidates.slice(0,CORE_HUB_LIMIT).forEach(n=>coreSet.add(n));
const coreHubTarget=Math.min(CORE_HUB_LIMIT+1,nodes.length);
if(coreSet.size<coreHubTarget){nodes.filter(n=>!coreSet.has(n)&&n.kind!=='local').sort((a,b)=>b.deg-a.deg||(b.pagerank||0)-(a.pagerank||0)).slice(0,Math.max(0,coreHubTarget-coreSet.size)).forEach(n=>coreSet.add(n))}
const coreBtn=hasDOM?document.createElement('button'):null,allBtn=hasDOM?document.createElement('button'):null,filterBtn=hasDOM?document.createElement('button'):null,drawer=hasDOM?document.createElement('div'):null,sideToggle=hasDOM?document.createElement('button'):null;
const overviewChip=hasDOM?document.getElementById('overviewChip'):null,crumbBar=hasDOM?document.getElementById('crumbBar'):null;
function syncFocusButtons(){if(!coreBtn||!allBtn)return;coreBtn.className=focusMode==='core'?'on':'';allBtn.className=focusMode==='all'?'on':'';coreBtn.setAttribute('aria-pressed',String(focusMode==='core'));allBtn.setAttribute('aria-pressed',String(focusMode==='all'))}
function setSideOpen(v){sideOpen=!!v;if(wrapEl&&wrapEl.classList&&wrapEl.classList.toggle)wrapEl.classList.toggle('sideOpen',sideOpen);if(sideToggle)sideToggle.hidden=!isNarrow||sideOpen||!sel}
function updateLayoutMode(){if(!wrapEl)return;const r=wrapEl.getBoundingClientRect?wrapEl.getBoundingClientRect():{width:W};const w=r.width||W||900;isNarrow=w<900;if(wrapEl.classList&&wrapEl.classList.toggle){wrapEl.classList.toggle('narrow',isNarrow);wrapEl.classList.toggle('tight',w<600)}if(sideToggle)sideToggle.hidden=!isNarrow||sideOpen||!sel}
function syncOverviewChrome(nsCount){
  if(overviewChip){
    const showHint=!kept&&focusMode==='core'&&!sel&&nodes.length>coreSet.size&&expandedIds.size===0&&!query;
    overviewChip.hidden=!showHint;
    if(showHint){
      const hubsShown=Math.max(0,coreSet.size-(owner?1:0));
      overviewChip.textContent=(owner?'Overview: you + top ':'Overview: top ')+hubsShown+' connected hubs · click to inspect or expand';
    }
  }
  if(crumbBar){
    if(!focusTrail.length||!sel){crumbBar.hidden=true;crumbBar.innerHTML='';return}
    crumbBar.hidden=false;
    const rootLabel=kept?kept.title:focusMode==='core'?'Overview':'Full graph';
    const items=['<button type="button" data-crumb="-1">'+rootLabel+'</button>'];
    focusTrail.forEach((id,idx)=>{
      const n=byId.get(id);if(!n)return;
      items.push('<span class="sep">›</span>');
      if(idx===focusTrail.length-1)items.push('<span class="cur">'+esc(n.name)+'</span>');
      else items.push('<button type="button" data-crumb="'+idx+'">'+esc(n.name)+'</button>');
    });
    crumbBar.innerHTML=items.join('');
    crumbBar.querySelectorAll('button[data-crumb]').forEach(btn=>{
      btn.onclick=()=>{
        const idx=Number(btn.dataset.crumb);
        if(idx<0){clearFocus();return}
        focusTrail.splice(idx+1);
        const target=byId.get(focusTrail[idx]);
        if(target){sel=target;ensureVisible(sel);panel(sel);draw()}
      };
    });
  }
}
function selectNode(n,opts){
  const o=opts||{};
  if(!n){clearFocus();return}
  if(o.pushTrail!==false){
    const existing=focusTrail.indexOf(n.id);
    if(existing>=0)focusTrail.splice(existing+1);
    else{focusTrail.push(n.id);if(focusTrail.length>5)focusTrail.shift()}
  }
  sel=n;
  panel(sel);
  //After the panel, which may cover them.
  if(kept)focusKept(sel);else if(o.recenter!==false)ensureVisible(sel);
  tellParent();
  draw();
}
function hiddenNeighborCount(n){
  if(!n||kept||focusMode!=='core')return 0;
  let count=0;
  const nearSet=selNear(n);
  nearSet.forEach(m=>{if(m!==n&&!coreSet.has(m)&&!off.has(m.type)&&!(expandedIds.has(n.id)))count++});
  return count;
}
if(hasDOM){
  if(LN>OVERVIEW_THRESHOLD&&topEl){
    const sw=document.createElement('div');sw.id='focusSwitch';
    coreBtn.type='button';coreBtn.textContent='Overview';coreBtn.title='Show you and your top '+CORE_HUB_LIMIT+' connected hubs — expand any hub to explore deeper';
    allBtn.type='button';allBtn.textContent='Full graph ('+LN+')';allBtn.title='Show every name and connection in the graph';
    coreBtn.onclick=()=>{focusMode='core';expandedIds.clear();syncFocusButtons();fit();paint()};
    allBtn.onclick=()=>{focusMode='all';syncFocusButtons();fit();paint()};
    sw.appendChild(coreBtn);sw.appendChild(allBtn);topEl.appendChild(sw);syncFocusButtons();
  }
  const restOriginal=document.getElementById('rest');
  if(topEl){
    filterBtn.id='filterToggle';filterBtn.type='button';filterBtn.textContent='Filters';filterBtn.setAttribute('aria-expanded','false');
    topEl.appendChild(filterBtn);
    drawer.id='filterDrawer';drawer.hidden=true;
    const row1=document.createElement('div');row1.className='drawerRow';
    const row2=document.createElement('div');row2.className='drawerRow';
    const leg=document.getElementById('legend');if(leg)row1.appendChild(leg);
    const lblChk=document.getElementById('labels');if(lblChk&&lblChk.parentNode)row2.appendChild(lblChk.parentNode);
    const srvBox=document.getElementById('servedbox');if(srvBox)row2.appendChild(srvBox);
    if(restOriginal)row2.appendChild(restOriginal);
    const note=document.createElement('p');note.className='legendNote';note.textContent='Double ring: key person or place · Soft halo: conversation cluster · Hollow dot: mentioned in one chat · Rings on you: monthly and yearly summaries.';
    drawer.appendChild(row1);drawer.appendChild(row2);drawer.appendChild(note);
    if(head)head.appendChild(drawer);
    filterBtn.onclick=()=>{drawerOpen=!drawerOpen;drawer.hidden=!drawerOpen;filterBtn.classList.toggle('open',drawerOpen);filterBtn.setAttribute('aria-expanded',String(drawerOpen));headH();size();if(!touched&&!sel)fit();paint()};
  }
  const cnt=document.getElementById('count');if(cnt&&topEl)topEl.appendChild(cnt);
  if(stageEl){
    const chip=document.createElement('div');chip.id='privacyChip';chip.textContent='On this Mac · Offline';stageEl.appendChild(chip);
    sideToggle.id='sideToggle';sideToggle.type='button';sideToggle.textContent='Details';sideToggle.hidden=true;
    sideToggle.onclick=()=>setSideOpen(true);stageEl.appendChild(sideToggle);
    const zb=document.createElement('div');zb.id='zoomBar';
    const zOut=document.createElement('button'),zIn=document.createElement('button'),zFit=document.createElement('button');
    zOut.type=zIn.type=zFit.type='button';zOut.textContent='−';zIn.textContent='+';zFit.textContent='Fit';
    zOut.setAttribute('aria-label','Zoom out');zIn.setAttribute('aria-label','Zoom in');zFit.setAttribute('aria-label','Fit graph to window');
    const zoomBy=k=>{const s=Math.max(0.15,Math.min(6,scale*k)),cx=W/2,cy=H/2;ox=cx-(cx-ox)*s/scale;oy=cy-(cy-oy)*s/scale;scale=s;touched=true;draw()};
    zOut.onclick=()=>zoomBy(0.75);zIn.onclick=()=>zoomBy(1.33);zFit.onclick=()=>{fit();draw()};
    zb.appendChild(zOut);zb.appendChild(zIn);zb.appendChild(zFit);stageEl.appendChild(zb);
  }
}
function fit(){touched=false;const ns=visible()[1],pool=ns.size?ns:new Set(nodes),side=kept?covered():0,w=W-side<280?W:W-side;if(!pool.size||W<=0||H<=0){scale=1;ox=W/2;oy=H/2;return}
  let x0=1e9,x1=-1e9,y0=1e9,y1=-1e9;for(const n of pool){x0=Math.min(x0,n.x);x1=Math.max(x1,n.x);y0=Math.min(y0,n.y);y1=Math.max(y1,n.y)}
  scale=Math.max(0.18,Math.min(kept?1.3:2.2,0.86*Math.min(w/(x1-x0+110),H/(y1-y0+110))));ox=w/2-scale*(x0+x1)/2;oy=H/2-scale*(y0+y1)/2}
//How much of the right side the open panel covers in a narrow page.
function covered(){return isNarrow&&sideOpen&&side&&side.getBoundingClientRect?side.getBoundingClientRect().width+16:0}
//In a kept drawing a thing opens, and somebody in it is only brought into view.
function focusKept(n){if(unfold(kept.hubs.has(n)?n:kept.open&&kept.shown[1].has(n)?kept.open:null)||n===kept.open)fit();ensureVisible(n)}
function focusNode(n){if(!n||W<=0||H<=0)return;if(kept){focusKept(n);return}touched=true;const target=Math.max(scale,LN>120?0.92:0.75);scale=Math.min(2.0,target);ox=Math.max(40,W-covered())/2-n.x*scale;oy=H/2-n.y*scale}
// Gentle, non-bouncing pan on click: keeps the current zoom and anchors all nodes, only sliding if the selected node sits near or outside an edge.
function ensureVisible(n){
  if(!n||W<=0||H<=0||(kept&&!kept.shown[1].has(n)))return;
  const drawerW=covered();
  const padX=64,padY=72,rightEdge=Math.max(padX+40,W-drawerW-padX);
  const sx=ox+n.x*scale,sy=oy+n.y*scale;
  if(sx>=padX&&sx<=rightEdge&&sy>=padY&&sy<=H-padY)return;
  touched=true;
  const targetX=Math.max(padX,(W-drawerW)/2),targetY=H/2;
  ox=targetX-n.x*scale;oy=targetY-n.y*scale;
}
function size(){const r=cv.getBoundingClientRect(),d=devicePixelRatio||1;W=r.width;H=r.height;cv.width=Math.max(1,W*d);cv.height=Math.max(1,H*d);ctx.setTransform(d,0,0,d,0,0);updateLayoutMode()}
let onlyServed=false;const hasServed=(DATA.entities||[]).some(e=>'served' in e);if(!hasServed)document.getElementById('servedbox').hidden=true;
const servedOk=l=>!onlyServed||(l.served!==false&&l.a.served!==false&&l.b.served!==false);
const showLink=l=>servedOk(l)&&!off.has(l.a.type)&&!off.has(l.b.type);
const selNear=n=>{const s=new Set();if(!n)return s;s.add(n);if(kept){kept.links.forEach(l=>{if(l.a===n)s.add(l.b);if(l.b===n)s.add(l.a)});return s}links.forEach(l=>{if(showLink(l)){if(l.a===n)s.add(l.b);if(l.b===n)s.add(l.a)}});if(n.home)s.add(n.home);(n.locals||[]).forEach(x=>s.add(x));return s};
function visible(){
  if(kept)return kept.shown;
  const baseLinks=links.filter(showLink),q=query.toLowerCase();
  const focusAll=focusMode==='all'||!!q||onlyServed;
  if(focusAll){
    const ns=new Set();baseLinks.forEach(l=>{ns.add(l.a);ns.add(l.b)});
    nodes.forEach(n=>{if(!off.has(n.type)&&(!onlyServed||n.served!==false))ns.add(n)});
    return [baseLinks,ns];
  }
  const ns=new Set();
  coreSet.forEach(n=>{if(!off.has(n.type))ns.add(n)});
  // Keep nodes anchored and stable: only explicit selection or expanded hubs add neighbors — never hover!
  expandedIds.forEach(id=>{const hub=byId.get(id);if(hub&&!off.has(hub.type))selNear(hub).forEach(n=>{if(!off.has(n.type))ns.add(n)})});
  if(sel&&!off.has(sel.type)){ns.add(sel);links.forEach(l=>{if(showLink(l)){if(l.a===sel&&coreSet.has(l.b))ns.add(l.b);if(l.b===sel&&coreSet.has(l.a))ns.add(l.a)}});if(sel.home&&!off.has(sel.home.type))ns.add(sel.home)}
  const ls=baseLinks.filter(l=>ns.has(l.a)&&ns.has(l.b));
  return [ls,ns];
}
let drawQueued=false,paintMs=0;
function draw(){if(drawQueued)return;if(typeof requestAnimationFrame!=='function'){paint();return}drawQueued=true;requestAnimationFrame(()=>{drawQueued=false;const t=nowMs();paint();paintMs=nowMs()-t})}
const WIDTHS=new Map(),widthOf=(font,s)=>{let m=WIDTHS.get(font);if(!m)WIDTHS.set(font,m=new Map());let w=m.get(s);if(w===undefined){w=ctx.measureText(s).width;m.set(s,w)}return w};
function overlaps(a,b){return a[0]<b[2]&&a[2]>b[0]&&a[1]<b[3]&&a[3]>b[1]}
function roundRectPath(x,y,w,h,r){if(typeof ctx.roundRect==='function'){ctx.beginPath();ctx.roundRect(x,y,w,h,r);return}ctx.beginPath();ctx.rect(x,y,w,h)}
//Somebody whose card is open but who has no place in a kept drawing (their city is not on the page) leaves it as it was.
function paint(){const chosen=sel;if(kept&&sel&&!kept.shown[1].has(sel))sel=null;paintAll();sel=chosen;document.getElementById('back').hidden=!sel}
function paintAll(){PAL=LIGHT;const K={hot:css('--hot'),edge:css('--edge'),muted:css('--muted'),surface:css('--surface'),text:css('--text')},[ls,ns]=visible();ctx.clearRect(0,0,W,H);
  if(laying){
    const pct=Math.floor(100*laid/TICKS);
    if(hasDOM){ctx.save();ctx.font='400 13px '+MONO;ctx.fillStyle=K.muted;ctx.textAlign='center';ctx.fillText('Arranging your map… '+pct+'%',W/2,H/2);ctx.restore()}
    const ce=document.getElementById('count');if(ce)ce.textContent='arranging the graph, '+pct+'%';
    return;
  }
  const X=n=>ox+n.x*scale,Y=n=>oy+n.y*scale,near=sel?new Set([sel]):null,crowd=kept&&sel&&sel===kept.open&&kept.hubs.get(sel)>CROWD;
  if(sel)ls.forEach(l=>{if(l.a===sel)near.add(l.b);if(l.b===sel)near.add(l.a)});
  if(sel){if(sel.home)near.add(sel.home);(sel.locals||[]).forEach(n=>near.add(n))}
  const hovNear=hover&&!sel?selNear(hover):null;
  ctx.setLineDash([]);
  const badgeBoxes=[];
  for(const c of nodes){if(kept||!c.locals||!ns.has(c))continue;const inside=c.locals.filter(n=>ns.has(n));const hiddenCount=c.locals.length-inside.length;if(!inside.length&&!hiddenCount)continue;
    let R=0;for(const n of inside)R=Math.max(R,Math.hypot(n.x-c.x,n.y-c.y)*scale+radius(n));R=inside.length?Math.max(R+7,c.R*scale):radius(c)+11;
    const hot=(sel&&(sel===c||sel.home===c))||(hovNear&&hovNear.has(c)),dim=sel&&!hot;ctx.beginPath();ctx.arc(X(c),Y(c),R,0,6.2832);
    if(dim&&hideRest)continue;ctx.globalAlpha=dim?0.015:hot?0.07:0.04;ctx.fillStyle=color(c.type);ctx.fill();ctx.globalAlpha=dim?0.06:hot?0.65:0.28;ctx.lineWidth=hot?1.5:1;ctx.strokeStyle=hot?K.hot:color(c.type);ctx.stroke();
    if(hiddenCount>0&&!dim&&scale>0.32&&hasDOM){const tag='+'+hiddenCount,tf='500 semi-condensed 10.5px '+MONO;ctx.font=tf;const tw=widthOf(tf,tag)+8,tx=X(c)+R*0.72,ty=Y(c)-R*0.72;badgeBoxes.push([tx-tw/2-2,ty-10,tx+tw/2+2,ty+10]);ctx.globalAlpha=1;ctx.fillStyle='#ffffff';roundRectPath(tx-tw/2,ty-8,tw,16,0);ctx.fill();ctx.strokeStyle=K.text;ctx.lineWidth=1;ctx.stroke();ctx.fillStyle=K.text;ctx.textAlign='center';ctx.fillText(tag,tx,ty+3.5)}}
  const dense=!sel&&ls.length>260;
  for(const l of ls){
    const hot=sel&&(l.a===sel||l.b===sel),hHot=hovNear&&(l.a===hover||l.b===hover);
    if(sel&&!hot&&hideRest)continue;
    if(dense&&!hHot&&scale<0.65&&l.a.kind==='local'&&l.b.kind==='local')continue;
    ctx.globalAlpha=(sel?(hot?1:0.12):hHot?1:hovNear?0.25:(dense?0.4:0.9))*(kept&&!hot&&!hHot&&!kept.open&&kept.home.get(l.a)!==l.b?0.5:1);
    ctx.strokeStyle=hot&&!crowd||hHot?K.hot:K.edge;
    ctx.lineWidth=hot&&!crowd||hHot?1.65:(dense?0.85:1.05);
    ctx.setLineDash(l.status==='planned'||l.flags.some(f=>f.startsWith('planned'))?[4,3]:[]);
    ctx.beginPath();ctx.moveTo(X(l.a),Y(l.a));ctx.lineTo(X(l.b),Y(l.b));ctx.stroke();
  }
  ctx.setLineDash([]);const q=query.toLowerCase();
  const selScore=n=>sel?(edgeMsgCount.get(sel.id+'\u001f'+n.id)||0):0;
  const order=[...ns].sort((a,b)=>(b===sel)-(a===sel)||(b===owner)-(a===owner)||(kept?kept.hubs.has(b)-kept.hubs.has(a):0)||(sel?selScore(b)-selScore(a):0)||(b.kind==='key')-(a.kind==='key')||(b.pagerank||0)-(a.pagerank||0)||b.deg-a.deg);
  for(const n of order){const r=radius(n),dim=(sel&&!near.has(n))||(hovNear&&!hovNear.has(n)),hit=q&&n.name.toLowerCase().includes(q);if(dim&&hideRest&&!hit)continue;ctx.globalAlpha=dim?0.12:1;const x=X(n),y=Y(n),on=hit||n===sel;markPath(n.type,x,y,r);
    if(!kept&&n.kind==='local'){ctx.fillStyle=on?ORANGE:K.surface;ctx.fill();ctx.lineWidth=1.4;ctx.strokeStyle=color(n.type);ctx.stroke();continue}
    ctx.fillStyle=on||n===owner?ORANGE:color(n.type);ctx.fill();ctx.lineWidth=1.4;ctx.strokeStyle=color(n.type);ctx.stroke();
    if(!kept&&n.kind==='key'){markPath(n.type,x,y,r+3.5);ctx.lineWidth=1.2;ctx.strokeStyle=color(n.type);ctx.stroke()}}
  //Where a lit tie meets the node at its far end: a small orange square, as on the design's circuit lines.
  if((sel||hovNear)&&!crowd){const c=sel||hover;for(const l of ls){if(l.a===l.b||(l.a!==c&&l.b!==c))continue;const o=l.a===c?l.b:l.a,dx=X(c)-X(o),dy=Y(c)-Y(o),d=Math.sqrt(dx*dx+dy*dy)+0.01,k=radius(o)+(!kept&&o.kind==='key'?6.5:3.5);if(d<k+radius(c)+12)continue;ctx.globalAlpha=1;ctx.fillStyle=ORANGE;ctx.fillRect(X(o)+dx/d*k-3,Y(o)+dy/d*k-3,6,6)}}
  if(sel&&ns.has(sel)){const r=radius(sel),x=X(sel),y=Y(sel);ctx.globalAlpha=1;ctx.beginPath();ctx.arc(x,y,r*1.3+8,0,6.2832);ctx.lineWidth=2;ctx.strokeStyle=K.hot;ctx.stroke()}
  if(owner&&ns.has(owner))for(const L of loops()){const hot=hoverLoop&&hoverLoop.s===L.s;if(sel&&sel!==owner&&hideRest)continue;ctx.globalAlpha=sel&&sel!==owner?0.06:0.75;ctx.beginPath();ctx.arc(L.x,L.y,L.r,0,6.2832);
    ctx.lineWidth=hot?2.1:L.s.kind==='year'?1.6:1;ctx.strokeStyle=hot?K.hot:L.s.kind==='year'?K.text:K.muted;ctx.stroke()}
  //The top strip belongs to the page's own line there (the overview note, or the way back): no name goes under it.
  const topKeep=sel||focusMode==='core'?46:4;
  const boxes=[],selBox=sel&&ns.has(sel)?[X(sel)-radius(sel)-16,Y(sel)-radius(sel)-16,X(sel)+radius(sel)+16,Y(sel)+radius(sel)+16]:null;
  const nodeBoxes=[...ns].map(n=>{const r=reach(n),nx=X(n),ny=Y(n);return [n,nx-r,ny-r,nx+r,ny+r]});
  let placed=0;const maxLabels=allLabels?10000:kept?200:(sel?28:Math.max(16,Math.min(40,Math.floor(W/24))));
  for(const n of order){
    const isSel=n===sel,isHov=n===hover,isOwn=n===owner,isHit=!!(q&&n.name.toLowerCase().includes(q));
    const eligible=isSel||isHov||isOwn||isHit||allLabels||(sel&&near.has(n))||(!sel&&!hovNear)||(hovNear&&hovNear.has(n));
    if(!eligible)continue;
    //All of a kept drawing: every thing has its name, under its people. Theirs come when there is room; among more than 60 people when the drawing is large enough, or when they are pointed at.
    const isGroup=kept&&!kept.open&&kept.hubs.has(n);
    if(kept&&!kept.open&&!isGroup&&!kept.roomy&&scale<0.75&&!isSel&&!isHov&&!(sel&&near.has(n))&&!(hovNear&&hovNear.has(n)))continue;
    if(!isSel&&!isHov&&!isOwn&&!isHit&&placed>=maxLabels)continue;
    const x=X(n),y=Y(n),r=reach(n);
    if(!isSel&&!isHov&&(x<-80||x>W+80||y<-40||y>H+40))continue;
    const font=(isSel||isOwn||isHov?'600 semi-condensed 12px ':'500 semi-condensed 11px ')+MONO;
    ctx.font=font;const w=widthOf(font,n.name),ph=20,pw=w+14;
    const cands=isSel?[[x,y+r+26,'center'],[x,y-r-20,'center'],[x+r+pw/2+18,y+4,'center'],[x-r-pw/2-18,y+4,'center']]:[[x,y+r+15,'center'],[x,y-r-9,'center'],[x+r+pw/2+8,y+4,'center'],[x-r-pw/2-8,y+4,'center']];
    if(isGroup){const [high,low]=kept.span.get(n),under=y+Math.max(r,low*scale+8)+15,over=y+Math.min(-r,high*scale-8)-9;
      //Close by, their people have names too, so its own stands right under it.
      cands.splice(scale<0.75?0:cands.length,0,...[[0,under],[-.4,under],[.4,under],[0,over],[-.4,over],[.4,over]].map(([k,cy])=>[x+k*pw,cy,'center']))}
    let chosen=null;
    for(const [cx,cy,al] of cands){
      const bx0=cx-pw/2,by0=cy-14,box=[bx0-2,by0-2,bx0+pw+2,by0+ph+2];
      if(!isSel&&!isHov&&(bx0<4||bx0+pw>W-4||by0<topKeep||by0+ph>H-4))continue;
      if(!isSel&&selBox&&overlaps(box,selBox))continue;
      if(!isSel&&!isHov&&nodeBoxes.some(([m,x0,y0,x1,y1])=>m!==n&&overlaps(box,[x0,y0,x1,y1])))continue;
      if(!isSel&&!isHov&&badgeBoxes.some(b=>overlaps(box,b)))continue;
      if(boxes.some(b=>overlaps(box,b)))continue;
      chosen=[cx,cy,al,bx0,by0,box];break;
    }
    if(!chosen){if(isSel||isHov){const cx=x,cy=y+r+(isSel?26:14),bx0=cx-pw/2,by0=cy-14;chosen=[cx,cy,'center',bx0,by0,[bx0-2,by0-2,bx0+pw+2,by0+ph+2]]}else continue}
    boxes.push(chosen[5]);placed++;
    //A name is a white box; what is in focus (the selection's ties, or what is under the pointer) has the ink line, and the selected name is white on ink.
    const lit=(sel&&near.has(n))||(hovNear&&hovNear.has(n));
    ctx.globalAlpha=lit||isOwn?1:0.92;ctx.fillStyle=isSel?K.text:'#ffffff';roundRectPath(chosen[3],chosen[4],pw,ph,0);ctx.fill();
    if(lit&&!crowd||isOwn){ctx.strokeStyle=K.text;ctx.lineWidth=1;ctx.stroke()}
    ctx.globalAlpha=1;ctx.fillStyle=isSel?'#ffffff':K.text;ctx.textAlign=chosen[2];ctx.fillText(n.name,chosen[0],chosen[1]);
  }
  ctx.globalAlpha=1;document.getElementById('back').hidden=!sel;
  syncOverviewChrome(ns.size);
  const hiddenTotal=nodes.length-ns.size;
  document.getElementById('count').textContent=((kept||focusMode==='core')&&hiddenTotal>0?'Showing '+ns.size+' of '+nodes.length+' names':ns.size+' names, '+ls.length+' connections shown')+(laying?' · arranging the graph, '+Math.floor(100*laid/TICKS)+'%':'')}
const selfEdges=((owner&&owner.summaries)||[]).slice().sort((a,b)=>(b.kind==='year')-(a.kind==='year')||(a.period||'').localeCompare(b.period||''));let hoverLoop=null;
function loops(){const out=[],n=selfEdges.length;if(!n||!owner)return out;const R0=radius(owner)*Math.max(1,Math.min(scale,2.2)),cx=ox+owner.x*scale,cy=oy+owner.y*scale;
  const rl=Math.max(3.5,Math.min(9,34/Math.sqrt(n)))*Math.max(0.8,Math.min(scale,1.8));let i=0,ring=0;
  while(i<n){const D=R0+rl+ring*(2*rl+3),cap=Math.max(6,Math.floor(2*Math.PI*D/(2*rl+3))),k=Math.min(cap,n-i);
    for(let j=0;j<k;j++,i++){const t=-Math.PI/2+2*Math.PI*j/k,s=selfEdges[i];out.push({s,x:cx+D*Math.cos(t),y:cy+D*Math.sin(t),r:s.kind==='year'?rl*1.25:rl})}ring++}
  return out}
function pickLoop(mx,my){if(!owner)return null;const [,ns]=visible();if(!ns.has(owner))return null;for(const L of loops()){if(Math.hypot(L.x-mx,L.y-my)<=L.r+3)return L}return null}
function pick(mx,my){let best=null,bd=1e9;const [,ns]=visible();for(const n of ns){const dx=ox+n.x*scale-mx,dy=oy+n.y*scale-my,d=Math.sqrt(dx*dx+dy*dy)-radius(n);if(d<9&&d<bd){bd=d;best=n}}return best}
const MONTH_NAMES=['January','February','March','April','May','June','July','August','September','October','November','December'],
  dayName=d=>{const m=/^(\d{2})-(\d{2})$/.exec(String(d??''));if(!m)return String(d??'');const mo=+m[1],da=+m[2];if(mo<1||mo>12||da<1||da>31)return String(d);return MONTH_NAMES[mo-1]+' '+da},
  PAST_LBL={'Lives in':'Past homes','From':'Earlier origin','Works at':'Past roles','Studied at':'Education','Partner':'Past partners','Family':'Family (ended)','Groups':'Past groups','Where':'Past locations'},
  cleanFlag=x=>{const s=String(x||'').replace(/_/g,' ').trim();return (s==='not shown'||s==='not confirmed')?'unconfirmed':s},
  fieldItem=i=>{const when=i.status==='ended'?(i.until&&i.ended_by!=='superseded'?'until '+i.until.slice(0,7):'ended'):i.status==='planned'?'planned':(i.since?(i.since_source==='stated'?'since ':'by ')+i.since.slice(0,7):'');
    const bits=[when,cleanFlag((i.note||'').replace(/_/g,' ')),i.unsure?'unsure which is current':''].filter(Boolean).join(', ');
    const meta=bits?(i.status==='planned'?` (${esc(bits)})`:` <span class="dim">(${esc(bits)})</span>`):'';
    const label=i.id?`<a data-id="${esc(i.id)}">${esc(i.name??'')}</a>`:esc(i.name??'');
    const link=label+meta;
    return i.status==='planned'?`<span class="dim">${link}</span>`:link},
  fieldLines=c=>((c&&c.fields)||[]).map(f=>{const items=f.items||[],now=items.filter(i=>i.status!=='ended');
    if(!now.length)return '';return `<p><b>${esc(f.label)}:</b> ${now.map(fieldItem).join('; ')}</p>`}).join(''),
  pastFieldLines=c=>((c&&c.fields)||[]).map(f=>{const past=(f.items||[]).filter(i=>i.status==='ended');
    if(!past.length)return '';const pl=PAST_LBL[f.label]||('Past '+String(f.label||'').toLowerCase());
    return `<p><b>${esc(pl)}:</b> ${past.map(fieldItem).join('; ')}</p>`}).join(''),
  distinctAliases=(nm,xs)=>{const base=String(nm||'').toLowerCase().replace(/\s+/g,' ').trim(),seen=new Set([base]),out=[];
    for(const x of (xs||[])){const k=String(x||'').toLowerCase().replace(/\s+/g,' ').trim();if(k&&!seen.has(k)){seen.add(k);out.push(String(x).trim())}}return out},
  cardLine=c=>{if(!c)return '';const out=[];if(c.birthday)out.push('<b>Birthday:</b> '+esc(dayName(c.birthday)));else if((c.birthday_also||[]).length)out.push('<b>Birthday:</b> unsure, '+c.birthday_also.map(dayName).map(esc).join(' or '));
    if((c.allergies||[]).length)out.push('<b>Allergies:</b> '+c.allergies.map(esc).join('; '));if((c.diet||[]).length)out.push('<b>Diet:</b> '+c.diet.map(esc).join('; '));return out.length?'<p>'+out.join(' · ')+'</p>':''};
function panel(n){if(side.dataset){if(n)side.dataset.node=n.id;else delete side.dataset.node;if(n&&n.type==='PERSON'&&n.identity!=='owner')side.dataset.person=n.id;else delete side.dataset.person}
  if(!n){side.innerHTML='<h3 class="emptyTitle">Explore your map</h3><p class="emptyHint">Select any person, place, or event to read what the graph holds. Drag to pan, scroll to zoom, or press Esc to clear.</p>';setSideOpen(false);return}
  const mine=links.filter(l=>(l.a===n||l.b===n)&&servedOk(l)),row=l=>{const out=l.a===n,o=out?l.b:l.a;
    const stLbl=l.status?esc(l.status)+' · ':'',startLbl=l.started_on?(l.started_on_source==='stated'?'since ':'by ')+esc(l.started_on.slice(0,7))+' · ':(l.from?'from '+esc(l.from.slice(0,7))+' · ':''),endLbl=l.to&&l.ended_by!=='superseded'?'until '+esc(l.to.slice(0,7))+' · ':'';
    return `<li>${out?'':'← '}<b>${esc((l.predicate||'').replace(/_/g,' '))}</b>${out?' → ':' '}<a data-id="${esc(o.id)}">${esc(o.name)}</a> <span class="dim">${esc((o.type||'').toLowerCase())}</span>`+
    `<div class="dim">${stLbl}${startLbl}${endLbl}${l.flags.map(f=>esc(f.split('@')[0])).filter((v,i,a)=>a.indexOf(v)===i).join(', ')}${l.flags.length?' · ':''}${esc(l.messages??0)} messages</div></li>`};
  const home=n.attached_to.map(id=>byId.get(id)).filter(Boolean).map(c=>`<a data-id="${esc(c.id)}">${esc(c.name)}</a>`).join(', ');
  const CARDED=new Set(['romantic','family_of','lives_in','from_place','works_at','studied_at','member_of','event_location']),
    OUT={friend_of:'Friends',works_with:'Works with',does_activity:'Does',owns:'Owns',traveled_to:'Trips',attended:'Went to',event_activity:'Activity',located_in:'Inside'},
    IN={attended:'Who went',friend_of:'Friends',works_with:'Works with',located_in:'Has inside'},groups={};
  mine.forEach(l=>{if(CARDED.has(l.predicate))return;const out=l.a===n,o=out?l.b:l.a,label=out?(OUT[l.predicate]||(l.predicate||'').replace(/_/g,' ')):(IN[l.predicate]||'← '+(l.predicate||'').replace(/_/g,' '));
    const flags=l.flags.map(f=>cleanFlag(f.split('@')[0])).filter(Boolean),from=l.from&&!l.from.startsWith('2000-01-01')?l.from.slice(0,7):'';
    const byK=(groups[label]=groups[label]||new Map()),slot=byK.get(o.id);
    if(!slot){byK.set(o.id,{from,o,flags:new Set(flags),count:1})}else{slot.count+=1;flags.forEach(fl=>slot.flags.add(fl));if(from>slot.from)slot.from=from}});
  const extraTies=[];
  const tieLines=Object.keys(groups).sort((a,b)=>(a!=='Who went')-(b!=='Who went')||a.localeCompare(b)).map(k=>{
    const xs=[...groups[k].values()].sort((a,b)=>b.from.localeCompare(a.from)||b.count-a.count).map(s=>{
      const bits=[s.from.replace('-','\u2060-\u2060'),s.count>1?'×'+s.count:'',...[...s.flags].sort()].filter(Boolean).join(', ');
      return `<a data-id="${esc(s.o.id)}">${esc(s.o.name)}</a>`+(bits?` <span class="dim">(${esc(bits)})</span>`:'')});
    if(xs.length>6)extraTies.push(`<p><b>More ${esc(k.toLowerCase())}:</b> ${xs.slice(6).join('; ')}</p>`);
    return `<p><b>${esc(k)}:</b> ${xs.slice(0,6).join('; ')}${xs.length>6?` <span class="dim">(+${xs.length-6} earlier)</span>`:''}</p>`}).join('');
  const TOP=new Set(['Partner','Family']),allFields=(n.card&&n.card.fields)||[],
    closest=fieldLines({fields:allFields.filter(f=>TOP.has(f.label))});
  const cardBody=closest+cardLine(n.card)+fieldLines({fields:allFields.filter(f=>!TOP.has(f.label))})+tieLines,
    pastHtml=pastFieldLines(n.card)+extraTies.join(''),
    aliases=distinctAliases(n.name,n.names),
    histParts=[pastHtml,aliases.length?`<p class="dim">Also written as: ${aliases.map(esc).join(', ')}</p>`:''].filter(Boolean).join(''),
    who=n.identity==='contact'?'saved contact':n.identity==='owner'?'you':n.kind==='local'?'local to one chat':n.kind==='shared'?'shared across chats':'';
  const hiddenCount=hiddenNeighborCount(n),isExpanded=expandedIds.has(n.id);
  const clusterBtnHTML=(focusMode==='core'&&(hiddenCount>0||isExpanded))
    ?'<div><button type="button" id="clusterToggle" class="clusterBtn'+(isExpanded?' on':'')+'">'+(isExpanded?'Collapse cluster':'Expand cluster (+'+hiddenCount+')')+'</button></div>'
    :'';
  side.innerHTML=`<div id="sideHead"><span class="dim">Details</span><button id="sideClose" type="button">Close</button></div><h2>${esc(n.name)}</h2><div class="type">${glyph(n.type)} ${esc(n.type.toLowerCase())}${who?' · '+who:''}${n.served===false?' · not shown to your assistant':''}</div>`+
    clusterBtnHTML+
    (home?`<p class="dim">Mentioned with ${home}</p>`:'')+
    (n.description&&!String(n.long_description||'').includes(n.description)?`<p class="lead">${esc(n.description)}</p>`:'')+
    (n.long_description!==undefined&&n.long_description!==null?(n.long_description?`<div class="bio">${n.long_description.split(/\n+/).map(d=>`<p>${labelLine(d)}</p>`).join('')}</div>`:'')
      :n.descriptions.filter(d=>d!==n.description).map(d=>`<p>${esc(d)}</p>`).join(''))+
    (()=>{const chs=Array.isArray(n.full_history)?n.full_history.filter(c=>c&&String(c.summary||'').trim()):(Array.isArray(n.milestones)?n.milestones.filter(c=>c&&c.kind==='chapter'&&String(c.summary||'').trim()):[]);
      if(!chs.length)return '';
      return `<details class="fullhist" open><summary class="sec">Full history (${chs.length})</summary>`+chs.map(c=>{
        const per=String(c.period||'').trim(),ttl=String(c.title||'').trim(),ps=String(c.summary||'').replace(/\r\n/g,'\n').split(/\n\n+/).map(p=>p.trim()).filter(Boolean);
        return `<div class="fhch">${per||ttl?`<p class="fhtitle">${[per&&`<span class="fhperiod">${esc(ttl?`(${per})`:per)}</span>`,esc(ttl)].filter(Boolean).join(' ')}</p>`:''}${ps.map(p=>`<p class="fhbody">${esc(p)}</p>`).join('')}</div>`;
      }).join('')+`</details>`;})()+
    (cardBody?`<div class="cardbox">${cardBody}</div>`:'')+
    (histParts?`<details class="sum"><summary>Earlier &amp; aliases</summary>${histParts}</details>`:'')+
    ((n.summaries||[]).length?(()=>{const heading=n.identity==='owner'?'Your years and months':'Month by month with you';
      const byYr=new Map();n.summaries.forEach(s=>{const p=String(s.period??'').trim(),yk=/^\d{4}/.test(p)?p.slice(0,4):'Other';if(!byYr.has(yk))byYr.set(yk,[]);byYr.get(yk).push(s)});
      return `<h3 class="sec">${heading} (${n.summaries.length})</h3>`+[...byYr.entries()].map(([yk,xs])=>
        `<div class="sumyr">${esc(yk)} <span class="dim">(${xs.length})</span></div>`+xs.map(s=>`<details class="sum" data-p="${esc(s.period??'')}"><summary>${esc(s.period??'')}${s.kind==='year'?' · the year':''}</summary><p>${esc(s.text??'')}</p></details>`).join('')).join('')})():'')+
    `<details class="sum"><summary>Every connection, with where it came from (${mine.length})</summary><ul>${mine.map(row).join('')}</ul></details>`+
    ((n.lines||[]).length?`<details class="sum"><summary>Notes it was written from (${n.lines.length})</summary><ul>${n.lines.map(l=>`<li><span class="dim">${esc(l.month??'')} · ${esc((l.category||'').replace(/_/g,' '))}</span> ${esc(l.text??'')} <span class="dim">(${esc(l.basis??'')}, ${esc((l.status||'').replace(/_/g,' '))})</span></li>`).join('')}</ul></details>`:'')+
    (n.descriptions.length&&n.long_description?`<details class="sum"><summary>Earlier notes about it (${n.descriptions.length})</summary>${n.descriptions.map(d=>`<p class="dim">${esc(d)}</p>`).join('')}</details>`:'');
  if(hasDOM&&side.querySelector){const cb=side.querySelector('#sideClose');if(cb)cb.onclick=()=>{setSideOpen(false);if(kept){fit();draw()}};const cl=side.querySelector('#clusterToggle');if(cl)cl.onclick=()=>{if(expandedIds.has(n.id))expandedIds.delete(n.id);else expandedIds.add(n.id);panel(n);draw()}}
  const backBtn=document.getElementById('back');if(backBtn)backBtn.hidden=!n;
  side.querySelectorAll('a[data-id]').forEach(a=>a.onclick=()=>{const target=byId.get(a.dataset.id);if(target){selectNode(target,{pushTrail:true,recenter:true})}});
  //In a narrow page the panel would lie over the people a kept thing was opened for: “Details” opens it.
  setSideOpen(!(kept&&isNarrow&&kept.hubs.has(n)))}
let drag=null,moved=false;
cv.onmousedown=e=>{if(laying)return;const n=pick(e.offsetX,e.offsetY);drag={n,x:e.offsetX,y:e.offsetY};moved=false;if(n)n.held=true};
cv.onmousemove=e=>{if(laying){tip.style.display='none';return}if(drag){const dx=e.offsetX-drag.x,dy=e.offsetY-drag.y;if(Math.abs(dx)+Math.abs(dy)>2)moved=true;if(drag.n){drag.n.x+=dx/scale;drag.n.y+=dy/scale}else{ox+=dx;oy+=dy;touched=true}drag.x=e.offsetX;drag.y=e.offsetY;draw();return}
  const L=pickLoop(e.offsetX,e.offsetY);if((L&&L.s)!==(hoverLoop&&hoverLoop.s)){hoverLoop=L;draw()}
  if(L){tip.style.display='block';tip.style.left=Math.min(W-240,e.offsetX+12)+'px';tip.style.top=(e.offsetY+12)+'px';tip.textContent=L.s.period+' · your '+L.s.kind+' summary';return}
  const n=pick(e.offsetX,e.offsetY);if(n!==hover){hover=n;draw()}if(n){tip.style.display='block';tip.style.left=Math.min(W-240,e.offsetX+12)+'px';tip.style.top=(e.offsetY+12)+'px';tip.textContent=n.name+' · '+n.type.toLowerCase()+' · '+n.deg+' connections'+(n.home?' · with '+n.home.name:n.locals?' · '+n.locals.length+' local':'')}else tip.style.display='none'};
window.onmouseup=()=>{if(laying){drag=null;return}if(drag){if(drag.n)drag.n.held=false;if(!moved){const L=!drag.n&&pickLoop(drag.x,drag.y);const nextSel=L?owner:(drag.n||null);if(nextSel){selectNode(nextSel,{pushTrail:true,recenter:true})}else{clearFocus()}
      if(L&&side.querySelectorAll){const d=[...side.querySelectorAll('details.sum')].find(x=>x.dataset.p===L.s.period);if(d){d.open=true;d.scrollIntoView({block:'center'})}}}drag=null;draw()}};
cv.onmouseleave=()=>{hover=null;tip.style.display='none';draw()};
cv.onwheel=e=>{e.preventDefault();const k=Math.exp(-e.deltaY*0.0015),s=Math.max(0.15,Math.min(6,scale*k));ox=e.offsetX-(e.offsetX-ox)*s/scale;oy=e.offsetY-(e.offsetY-oy)*s/scale;scale=s;touched=true;draw()};
const legend=document.getElementById('legend');TYPES.filter(t=>nodes.some(n=>n.type===t)).forEach(t=>{const c=document.createElement('span');c.className='chip';
  c.innerHTML=`${glyph(t)}${t.toLowerCase()} <span class="dim">${nodes.filter(n=>n.type===t).length}</span>`;c.onclick=()=>{off.has(t)?off.delete(t):off.add(t);c.classList.toggle('off');draw()};legend.appendChild(c)});
document.getElementById('served').onchange=e=>{onlyServed=e.target.checked;draw()};document.getElementById('labels').onchange=e=>{allLabels=e.target.checked;draw()};
document.getElementById('q').oninput=e=>{query=e.target.value.trim();const hit=query&&nodes.find(n=>n.name.toLowerCase().includes(query.toLowerCase()));if(hit){sel=hit;focusNode(sel);panel(sel)}draw()};
const tbl=document.getElementById('tbl'),tblBox=tbl.parentNode;let tblBuilt=false;
const buildTable=()=>{if(tblBuilt)return;tblBuilt=true;tbl.insertAdjacentHTML('beforeend',links.map(l=>`<tr><td>${esc(l.subject??l.a.name??'')}</td><td>${esc(l.predicate??'')}</td><td>${esc(l.object??l.b.name??'')}</td><td>${esc(l.status||'')}</td><td>${esc(l.from?l.from.slice(0,7):'')}</td><td>${esc(l.to&&l.ended_by!=='superseded'?l.to.slice(0,7):'')}</td><td>${esc(l.flags.join(' '))}</td><td>${esc(l.messages??0)}</td></tr>`).join(''))};
if(tblBox.open)buildTable();else tblBox.addEventListener('toggle',()=>{if(tblBox.open)buildTable()});
const restBtn=document.getElementById('rest');restBtn.onclick=()=>{hideRest=!hideRest;restBtn.textContent=hideRest?'Hide rest':'Dim rest';draw()};
const tellParent=()=>{try{if(parent!==window)parent.postMessage({graphSelect:sel?sel.name:null,from:window.name},'*')}catch(x){}};
const clearFocus=()=>{sel=null;focusTrail.length=0;expandedIds.clear();if(kept)unfold(null);panel(null);fit();draw();tellParent()};
document.getElementById('back').onclick=clearFocus;
if(window.addEventListener){
window.addEventListener('keydown',e=>{if(e.key==='Escape'&&sel)clearFocus()});
window.addEventListener('message',e=>{const d=e.data;if(!d||!('graphSelect' in d)||e.source===window)return;const nm=d.graphSelect,low=nm&&String(nm).toLowerCase();
  const hit=low&&(nodes.find(n=>n.name.toLowerCase()===low));sel=hit||null;if(sel)focusNode(sel);panel(sel);if(!sel)fit();draw()});
}
function selectFromHash(){const m=/^#entity=(.+)$/.exec(location.hash||'');if(!m)return;try{const id=decodeURIComponent(m[1]),hit=byId.get(id);if(hit){if(focusTrail[focusTrail.length-1]!==hit.id)focusTrail.length=0;sel=hit;panel(sel);focusNode(sel)}}catch(_){}}
const nowMs=()=>typeof performance!=='undefined'&&performance.now?performance.now():Date.now();
let lastShow=0;
function layoutSlice(){const t0=nowMs();do{layoutTick(laid++)}while(laid<TICKS&&nowMs()-t0<40)}
function layoutShow(){draw();lastShow=nowMs()}
//People and one kind of thing, each thing with its people round it, and nothing else. The app says who belongs to what, so its list and the drawing
//agree: {title, groups: [[id, [people]], …], open}, most people first. Somebody in several groups stands in the smallest, with a line to the others.
//The thing that is open is by itself, with all of its people. The big drawing's places come back with null.
let keepNext;
//People in rings round the middle, `arc` apart along a ring and the rings `gap` apart.
function rings(ps,first,gap,arc){const out=[];for(let i=0,ring=0;i<ps.length;ring++){const r=first+ring*gap,k=Math.min(ps.length-i,Math.floor(6.2832*r/arc));
  for(let j=0;j<k;j++,i++){const t=6.2832*(j+ring/2)/k-1.5708;out.push([ps[i],r*Math.cos(t),r*Math.sin(t)])}}return out}
//Names are wide, so everything is a quarter wider than high.
//With more people than this round one thing, their lines and names are drawn quietly.
const CROWD=24,WIDE=1.25,hubSize=k=>9+2.4*Math.sqrt(k);
function keep(asked){
  if(laying){keepNext=asked;return}
  const said=asked?JSON.stringify([asked.title,asked.groups]):null,old=kept,had=sel,shut=!sideOpen;
  if(!kept||kept.said!==said){
    if(kept)kept.from.forEach((p,n)=>{n.x=p[0];n.y=p[1]});
    kept=null;hover=null;expandedIds.clear();focusTrail.length=0;
    //Laid out for the room it will have: what the page hides for it is hidden first.
    if(hasDOM){document.documentElement.classList.toggle('kept',!!asked);headH();size()}
    if(asked)arrange(asked,said);
  }
  if(!old&&!kept)return;
  const h=kept&&asked.open?byId.get(asked.open):null,moved=kept?unfold(h&&kept.hubs.has(h)?h:null):false;
  if(old===kept&&!moved)return;
  //Whatever was closed is let go of, for the one that was opened in its place if there is one (nobody hears of a moment with neither). Somebody whose
  //card is open is not, unless another kind is kept and they are not in it.
  if(sel&&kept&&sel!==kept.open){const same=old&&old.title===kept.title;if(kept.hubs.has(sel)||same&&old.hubs.has(sel))sel=kept.open;else if(!same&&!kept.nodes.has(sel))sel=null}
  if(side.dataset){if(kept)side.dataset.kept=kept.title;else delete side.dataset.kept}
  if(hasDOM){document.documentElement.classList.toggle('kept',!!kept);headH();size()}
  panel(sel);if(sel&&sel===had&&shut)setSideOpen(false);fit();if(sel){if(kept)ensureVisible(sel);else focusNode(sel)}draw();
}
function arrange(asked,said){
  const hubs=new Map(),home=new Map(),ls=[],ns=new Set();
  for(const [id,ids] of asked.groups){
    const h=byId.get(id),ps=[...new Set(ids)].map(p=>byId.get(p)).filter(p=>p&&p!==h);if(!h||hubs.has(h)||!ps.length)continue;
    hubs.set(h,ps.length);ns.add(h);
    for(const p of ps){ns.add(p);ls.push({a:p,b:h,flags:[],status:''});if(!home.has(p)||hubs.get(home.get(p))>ps.length)home.set(p,h)}
  }
  const own=new Map([...hubs.keys()].map(h=>[h,[]])),from=new Map([...ns].map(n=>[n,[n.x,n.y]])),roomy=home.size<=60;home.forEach((h,p)=>own.get(h).push(p));
  const groups=[...own].map(([h,ps])=>{const spots=roomy?rings(ps,78,54,84):rings(ps,1.2*hubSize(hubs.get(h))+26,32,34);return {h,spots,rim:spots.length?Math.hypot(spots[spots.length-1][1],spots[spots.length-1][2]):20}});
  //The round groups side by side from the middle outwards, in the shape of the window, each with room for its name under it.
  const shape=Math.max(.6,Math.min(1.6,Math.sqrt((W||1)/(H||1)/WIDE)));
  const pack=line=>{const discs=groups.map(g=>({g,r:g.rim+16+line/2})).sort((a,b)=>b.r-a.r),done=[];let w=1,t=1;
    for(const d of discs){let x=0,y=0;for(let a=0;done.some(o=>Math.hypot(o.x-x,o.y-y)<o.d.r+d.r);a+=.3){x=7*a*Math.cos(a)*shape;y=7*a*Math.sin(a)/shape}
      done.push({d,x,y});const up=y-line/2;d.g.h.x=x*WIDE;d.g.h.y=up;for(const [p,dx,dy] of d.g.spots){p.x=(x+dx)*WIDE;p.y=up+dy}
      w=Math.max(w,2*(Math.abs(x)+d.r)*WIDE);t=Math.max(t,2*(Math.abs(y)+d.r))}
    return .86*Math.min(1.6,(W||1)/w,(H||1)/t)};
  pack(26/Math.max(.18,pack(30)));
  kept={title:asked.title,said,roomy,hubs,home,nodes:ns,links:ls,from,at:null,open:null,shown:[ls,ns],span:new Map(groups.map(g=>[g.h,[Math.min(0,...g.spots.map(q=>q[2])),Math.max(0,...g.spots.map(q=>q[2]))]]))};
}
//One thing by itself with everybody in it round it, or all of them again; whether that changed anything.
function unfold(h){
  if(kept.open===h)return false;
  if(kept.open)kept.at.forEach((p,n)=>{n.x=p[0];n.y=p[1]});
  kept.open=h;kept.shown=[kept.links,kept.nodes];
  if(h){const ls=kept.links.filter(l=>l.b===h),ps=ls.map(l=>l.a);kept.shown=[ls,new Set([h,...ps])];
    kept.at=new Map([...kept.shown[1]].map(n=>[n,[n.x,n.y]]));h.x=h.y=0;for(const [p,x,y] of rings(ps,1.2*hubSize(ps.length)+(ps.length>CROWD?100:62),50,84)){p.x=x*WIDE;p.y=y}}
  return true;
}
function layoutFinish(){layoutEnd();laying=false;if(keepNext!==undefined){const asked=keepNext;keepNext=undefined;keep(asked)}if(!sel)selectFromHash();if(sel)focusNode(sel);else if(!touched)fit();draw()}
function layoutLoop(){layoutSlice();if(laid>=TICKS)layoutFinish();else{if(nowMs()-lastShow>Math.max(250,5*paintMs))layoutShow();setTimeout(layoutLoop,0)}}
function start(){headH();size();panel(null);layoutBegin();
  if(typeof setTimeout!=='function'||LN<2){layoutSync();laying=false;fit();selectFromHash();draw();return}
  layoutSlice();if(laid>=TICKS){layoutFinish();return}
  draw();lastShow=nowMs();setTimeout(layoutLoop,0)}
//A kept drawing that nobody has moved goes on filling the window: in another shape of it the things stand differently.
function again(){const k=kept,open=k.open,[title,groups]=JSON.parse(k.said);k.from.forEach((p,n)=>{n.x=p[0];n.y=p[1]});arrange({title,groups},k.said);if(open)unfold(open)}
// Told of a size it already has, the drawing stays where it is.
const resized=()=>{const w=W,h=H;headH();size();if(kept&&!touched&&W&&H&&(W!==w||H!==h)){again();fit()}paint()};
window.onresize=resized;
if(typeof ResizeObserver!=='undefined'){new ResizeObserver(resized).observe(document.getElementById('stage'))}
if(document.fonts&&document.fonts.ready)document.fonts.ready.then(()=>{WIDTHS.clear();draw()});
start();
"""#

    private static let profilesCSS = #"""
:root{color-scheme:light;--surface:#ffffff;--wash:#f3f3f3;--text:#111111;--muted:#5f5f5f;--line:#dedede;--accent:#c23c00;--orange:#ff5a1f;--mono:"Martian Mono",ui-monospace,SFMono-Regular,Menlo,monospace}
*{box-sizing:border-box}
body{margin:0;font:400 13px/1.5 var(--mono);font-stretch:87%;background:var(--surface);color:var(--text);-webkit-font-smoothing:antialiased}
button,input{font:inherit;font-stretch:inherit;color:inherit;border-radius:0;margin:0}
:focus{outline:none}
:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
main{max-width:860px;margin:0 auto;padding:18px 28px 96px}
h1,h2,h3{font-weight:400;font-stretch:75%;letter-spacing:-.045em;line-height:1.08;margin:0}
h4,p,dl,dd{margin:0}
h1{font-size:24px}
main>p.dim{margin:5px 0 4px;font-size:12px}
h2{font-size:20px;margin:22px 0 0;display:flex;align-items:baseline;gap:10px}
h2[hidden],.card[hidden],#emptyState[hidden],#backTo[hidden]{display:none!important}
h2 .dim{font-size:12px;font-stretch:87%;letter-spacing:0}
.dim{color:var(--muted)}
#bar{position:sticky;top:0;background:var(--surface);padding:8px 0;border-bottom:1px solid var(--line);z-index:4;display:flex;flex-direction:column;gap:6px;font-size:12px}
#barTop{display:flex;gap:6px 14px;align-items:center;flex-wrap:wrap}
#q{-webkit-appearance:none;appearance:none;padding:0 10px;border:1px solid var(--text);background:var(--surface);color:var(--text);min-width:0;flex:1 1 180px;height:32px}
#q::placeholder{color:var(--muted);opacity:1}
#q:focus{outline:2px solid var(--accent);outline-offset:-2px}
#servedbox{display:inline-flex;align-items:center;gap:8px;color:var(--text);cursor:pointer}
#servedbox[hidden]{display:none}
input[type=checkbox]{-webkit-appearance:none;appearance:none;flex:none;position:relative;width:16px;height:16px;border:1.4px solid var(--text);background:var(--surface);cursor:pointer}
input[type=checkbox]:checked{background:var(--orange)}
input[type=checkbox]:checked::after{content:"";position:absolute;left:4px;top:1px;width:4px;height:8px;border:solid var(--text);border-width:0 1.8px 1.8px 0;transform:rotate(45deg)}
#bar a,#backTo,.copybtn{color:var(--text);text-decoration:underline;text-underline-offset:4px;text-decoration-thickness:1px}
#bar a{margin-left:auto}
#backTo,.copybtn{border:0;background:none;padding:0;cursor:pointer}
#bar a:hover,#backTo:hover,.copybtn:hover{color:var(--accent)}
#secTabs{display:flex;flex-wrap:wrap;gap:2px;align-items:center}
.secTab{height:28px;padding:0 4px;border:0;background:none;font-stretch:75%;cursor:pointer;white-space:nowrap}
.secTab span{color:var(--muted)}
.secTab.on span{color:inherit}
.secTab:hover{background:var(--wash)}
.secTab.on{background:var(--text);color:#fff}
.secTab:focus-visible{outline-offset:-2px}
.card{position:relative;padding:40px 26px 20px;margin:4px 0 20px;content-visibility:auto;contain-intrinsic-size:auto 300px;overflow-wrap:break-word}
.card::before{content:"";position:absolute;z-index:-1;left:0;right:0;top:24px;bottom:0;border:1.4px solid var(--text)}
.card::after{content:"";position:absolute;left:26px;top:7px;width:76px;height:18px;background:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='76' height='18'%3E%3Cpath d='M.5 18 9 .5h58L75.5 18' fill='%23ff5a1f' stroke='%23111'/%3E%3C/svg%3E") no-repeat}
.copybtn{position:absolute;top:0;right:3px;height:22px;font-size:12px}
.copybtn:focus-visible{outline-offset:-1px}
.cardhead .tag{display:block;margin-top:4px}
.card h3{font-size:38px;font-weight:600;min-width:0;overflow-wrap:anywhere}
.card h3:focus-visible{outline-offset:2px}
.tag{color:var(--muted)}
.cols{display:grid;grid-template-columns:minmax(0,1.12fr) minmax(0,1fr);gap:14px 30px}
.cols.one{grid-template-columns:minmax(0,1fr)}
.cols:not(.one)>.chart{padding:5px 0 8px}
.facts{margin-top:8px}
.rest{border-top:1px solid var(--text);margin-top:12px;padding-top:10px}
.facts>div{display:grid;grid-template-columns:96px minmax(0,1fr);gap:8px}
.facts>div+div{margin-top:4px}
.facts.wide{margin-top:6px}
dt{font-weight:600}
.plot{height:79px;margin-top:6px}
.plot svg{display:block;width:100%;height:79px;fill:var(--text)}
.plot .early{fill:var(--line)}
.plot .jan{stroke:var(--line);vector-effect:non-scaling-stroke}
.plot .v0{fill:var(--muted);opacity:.5}
.plot .v1{fill:#e5cfa8}
.plot .v2{fill:#dfb986}
.plot .v3{fill:#d99e63}
.plot .v4{fill:#cf8042}
.plot .v5{fill:#c56129}
.plot .v6{fill:#b33c05}
.plot .v7{fill:#983109}
.plot .v8{fill:#7b260b}
.plot .v9{fill:#5e1c0a}
.axis{position:relative;height:16px;margin-top:3px;font-size:12px;line-height:16px;color:var(--muted)}
.axis span{position:absolute}
.chart .sum{font-size:12px;margin-top:5px}
.cap{font-size:11px;color:var(--muted);margin-top:3px}
.card h4{font:inherit;font-weight:600;font-stretch:inherit}
.short+.catchup,.bio+.catchup{margin-top:13px}
.card .catchup h4{font-size:19px;font-weight:500;font-stretch:75%;letter-spacing:-.03em;line-height:1.2}
.catchup>div{margin-top:6px}
.catchup p+p{margin-top:4px}
.catchup .ask{font-size:15px;font-weight:500}
.knows{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.rest>*+.knows{margin-top:14px}
.knows>a,.knows>.box{display:flex;align-items:center;min-height:36px;max-width:100%;padding:3px 11px;font-size:12px}
.knows>a{background:var(--text);color:#fff;text-decoration:none}
.knows>a:hover{background:var(--accent)}
.knows>.box{border:1px solid var(--line)}
summary{list-style:none;cursor:pointer;display:flex;align-items:baseline;gap:10px}
summary::-webkit-details-marker{display:none}
summary::after{content:"";flex:none;width:6px;height:6px;margin:0 4px 0 auto;border:solid var(--muted);border-width:0 1.2px 1.2px 0;transform:translateY(-3px) rotate(45deg)}
details[open]>summary::after{transform:rotate(225deg)}
summary:hover{color:var(--accent)}
summary:focus-visible{outline-offset:-2px}
.folds{margin-top:18px}
.fold{border-top:1px solid var(--line)}
.fold>summary{padding:10px 0}
.fold>.in{padding:0 0 16px}
.fold:last-child{margin-bottom:-6px}
.fold.bio{border:0;margin:4px 0 0}
.bio>summary{display:inline-flex;gap:0;padding:4px 0}
.bio>summary::before{content:"+";width:18px;font-weight:600;color:var(--accent)}
.bio[open]>summary::before{content:"\2212"}
.bio>summary::after{display:none}
.bio>summary>span{text-decoration:underline;text-underline-offset:4px;text-decoration-thickness:1px}
.bio>.in{padding:4px 0 6px}
.bio .in>p.part{padding-bottom:10px}
.fold h4{margin:16px 0 8px}
.kv>div,.kept>div,.end>div{display:grid;grid-template-columns:128px minmax(0,1fr) auto;gap:8px;padding:8px 0;border-top:1px solid var(--line)}
.date{font-size:12px;color:var(--muted)}
.fhch{padding:12px 0;border-top:1px solid var(--line)}
.fhch.part{display:grid;grid-template-columns:128px minmax(0,1fr);column-gap:8px}
.fhperiod{font-size:13px;font-weight:400}
.fhlabel,.fhtitle{font-weight:600}
.fhtitle{font-size:14px;margin-bottom:3px}
.fhbody+.fhbody{margin-top:6px}
.sumyr{margin:14px 0 6px;font-weight:500}
.sumyr:first-child{margin-top:4px}
.sumyr .dim{font-weight:400}
.sums details{border-top:1px solid var(--line)}
.sums details>summary{padding:6px 0}
.sums details p{margin:2px 0 12px;max-width:76ch}
body.groups-mode main{display:flex;flex-direction:column}
body.groups-mode main>h1{order:-1000001}
body.groups-mode main>p.dim{order:-1000000}
body.groups-mode #bar{order:-999999}
body.groups-mode #groupsHubHead{order:-999998}
body.groups-mode #emptyState{order:999999}
#groupsHubHead{flex-direction:column;align-items:flex-start;gap:6px}
#groupsHubHead[hidden]{display:none!important}
#groupsHubHead .ghrow{display:flex;align-items:baseline;gap:10px}
#groupsHubHead .ghnote{font-size:12px;line-height:1.5;font-stretch:87%;letter-spacing:0;color:var(--muted)}
#emptyState{margin:28px 0;padding:26px;border:1px solid var(--text)}
#emptyState h3{font-size:22px;margin:0 0 8px}
#emptyState p{margin:0 0 16px;color:var(--muted)}
#resetFilters{height:32px;padding:0 12px;border:1px solid var(--text);background:var(--surface);cursor:pointer}
#resetFilters:hover{background:var(--text);color:#fff}
@media (max-width:640px){main{padding:14px 16px 72px}.cols{grid-template-columns:minmax(0,1fr)}.kv>div,.kept>div,.end>div{grid-template-columns:104px minmax(0,1fr)}.date{grid-column:2}.fhch.part{display:block}}
"""#

    private static let profilesJS = #"""
const bar=document.getElementById('bar'),q=document.getElementById('q'),cards=[...document.querySelectorAll('.card')],heads=[...document.querySelectorAll('h2')],sv=document.getElementById('served'),mainEl=document.querySelector('main'),backTo=document.getElementById('backTo');
if(!cards.some(c=>c.dataset.s))document.getElementById('servedbox').hidden=true;
let activeType='ALL';
const hubThreshold=cards.some(c=>Number(c.dataset.people||0)>=3)?3:(cards.some(c=>Number(c.dataset.people||0)>=2)?2:Infinity);
const isHub=c=>hubThreshold<Infinity?Number(c.dataset.people||0)>=hubThreshold:(c.dataset.sec==='Groups');
const hasHubs=hubThreshold<Infinity||heads.some(h=>(h.childNodes[0]?.textContent?.trim()||'')==='Groups');
const groupsHubHead=document.createElement('h2');groupsHubHead.id='groupsHubHead';groupsHubHead.hidden=true;
const ghRow=document.createElement('span');ghRow.className='ghrow';
const ghTitle=document.createTextNode('Groups ');
const ghCount=document.createElement('span');ghCount.className='dim';ghCount.textContent='0';
ghRow.appendChild(ghTitle);ghRow.appendChild(ghCount);
const ghNote=document.createElement('p');ghNote.className='ghnote';ghNote.textContent='Places, activities, schools, organizations, and groups ranked by distinct people connected.';
groupsHubHead.appendChild(ghRow);groupsHubHead.appendChild(ghNote);
if(mainEl)mainEl.appendChild(groupsHubHead);
const showTab=()=>document.querySelectorAll('.secTab').forEach(x=>{const on=x.dataset.sec===activeType;x.classList.toggle('on',on);x.setAttribute('aria-pressed',String(on))});
if(bar){
  const top=document.createElement('div');top.id='barTop';
  while(bar.firstChild)top.appendChild(bar.firstChild);
  bar.appendChild(top);
  if(heads.length>1||hasHubs){
    const tabs=document.createElement('div');tabs.id='secTabs';
    const mkTab=(key,label)=>{const b=document.createElement('button');b.type='button';b.className='secTab';b.append(label+' ',document.createElement('span'));b.dataset.sec=key;b.onclick=()=>{activeType=key;showTab();apply();window.scrollTo({top:0});near()};return b};
    tabs.appendChild(mkTab('ALL','All'));
    let addedGroups=false;
    heads.forEach(h=>{const title=h.childNodes[0]?.textContent?.trim()||h.textContent.trim();h.dataset.sec=title;if(title==='Groups')addedGroups=true;tabs.appendChild(mkTab(title,title))});
    if(hasHubs&&!addedGroups)tabs.appendChild(mkTab('Groups','Groups'));
    bar.appendChild(tabs);
    showTab();
  }
}
const empty=document.createElement('div');empty.id='emptyState';empty.hidden=true;
empty.innerHTML='<h3>No matching profiles</h3><p>Try a different name or clear the active filters.</p><button id="resetFilters" type="button">Reset filters</button>';
if(mainEl)mainEl.appendChild(empty);
let section='';
for(const el of mainEl.children){if(el.tagName==='H2')section=el.dataset.sec||el.childNodes[0]?.textContent?.trim()||'';else if(el.classList.contains('card'))el.dataset.sec=section}
const apply=()=>{const w=q.value.trim().toLowerCase().split(/\s+/).filter(Boolean);let n=0,hubCount=0;const secCounts={},secShown={};let qCount=0;
  const inGroups=(activeType==='Groups'&&hubThreshold<Infinity);
  document.body.classList.toggle('groups-mode',inGroups);
  cards.forEach(c=>{const t=c.dataset.t,sec=c.dataset.sec,baseOk=w.every(x=>t.includes(x))&&!(sv.checked&&c.dataset.s==='n');if(baseOk){qCount++;secCounts[sec]=(secCounts[sec]||0)+1;if(isHub(c))hubCount++}const ok=(inGroups?isHub(c):(activeType==='ALL'||sec===activeType))&&baseOk;c.hidden=!ok;c.style.order=(inGroups&&ok)?String(-(Number(c.dataset.people||0))):'';if(ok){n++;secShown[sec]=(secShown[sec]||0)+1}});
  heads.forEach(h=>{const c=secShown[h.dataset.sec||h.childNodes[0]?.textContent?.trim()||'']||0;h.hidden=inGroups||!c;if(c)h.querySelector('.dim').textContent=c});
  groupsHubHead.hidden=!(inGroups&&n>0);
  if(inGroups)ghCount.textContent=String(n);
  document.querySelectorAll('.secTab').forEach(b=>{const key=b.dataset.sec;const c=key==='ALL'?qCount:(key==='Groups'&&hubThreshold<Infinity?hubCount:(secCounts[key]||0));b.lastChild.textContent=c});
  const total=cards.length,isFiltered=!!(w.length||sv.checked||activeType!=='ALL');
  document.getElementById('n').textContent=isFiltered?(n+' of '+total+(total===1?' profile':' profiles')):(n+(n===1?' profile':' profiles'));
  empty.hidden=n>0;
  // In the order they stand in: by people among the groups, else as they are.
  listed=cards.filter(c=>!c.hidden);if(inGroups)listed.sort((a,b)=>a.style.order-b.style.order);
  near()};
// WebKit leaves a card undrawn until it comes near (content-visibility), and now and then forgets one that is in view: an empty space as tall
// as a card. So the page draws what is in view, and half a window below it, itself.
let listed=[];
const near=()=>{let a=0,b=listed.length;while(a<b){const m=a+b>>1;if(listed[m].getBoundingClientRect().bottom>0)b=m;else a=m+1}
  for(;a<listed.length&&listed[a].getBoundingClientRect().top<innerHeight*1.5;a++)listed[a].style.contentVisibility='visible'};
['scroll','resize','focus'].forEach(e=>window.addEventListener(e,near,{passive:true}));document.addEventListener('visibilitychange',near);
q.oninput=apply;sv.onchange=apply;
const clearFilters=()=>{q.value='';sv.checked=false;activeType='ALL';showTab();apply()};
const rst=document.getElementById('resetFilters');
if(rst)rst.onclick=clearFilters;
apply();
// Going from one profile to the next. The address is "#entity=<id>", as on the Graph page, so another screen can open a profile too.
const nameOf=c=>c.querySelector('h3').textContent.trim();
const cardAt=hash=>{try{return hash.startsWith('#entity=')?document.getElementById('entity='+decodeURIComponent(hash.slice(8))):null}catch(_){return null}};
const trail=[];
const showBack=()=>{const from=trail[trail.length-1];backTo.hidden=!from;backTo.textContent=from?'← Back to '+nameOf(from):''};
// A card takes its real height only when it is drawn (content-visibility), so the ones just above would push the card away as they come
// near. Draw those first, then go there once; look again for a moment in case the page has moved, unless the reader has moved it.
let landing=0;
['wheel','mousedown','keydown'].forEach(e=>window.addEventListener(e,()=>{landing++},{passive:true}));
const bringUp=c=>{const mine=++landing;
  let above=0;for(let p=c;p&&above<innerHeight*2;p=p.previousElementSibling)if(p.classList.contains('card')&&!p.hidden){p.style.contentVisibility='visible';if(p!==c)above+=p.offsetHeight}
  const head=c.previousElementSibling,top=head&&head.tagName==='H2'&&!head.hidden?head:c;
  const to=()=>{if(mine!==landing)return;const off=Math.round(top.getBoundingClientRect().top-bar.offsetHeight-(top===c?4:14));if(off)window.scrollBy(0,off)};
  to();[30,120,300].forEach(ms=>setTimeout(to,ms))};
function selectFromHash(){const c=cardAt(location.hash);if(!c)return;if(c.hidden)clearFilters();bringUp(c);const h=c.querySelector('h3');h.tabIndex=-1;h.focus({preventScroll:true})}
const go=c=>{const hash='#'+c.id.slice(0,7)+encodeURIComponent(c.id.slice(7));if(location.hash===hash)selectFromHash();else location.hash=hash};
window.addEventListener('hashchange',selectFromHash);
backTo.onclick=()=>{const c=trail.pop();showBack();if(c)go(c)};
if(location.hash)selectFromHash();
// A folded part becomes elements when it is first opened (or copied): before a click opens it, and whenever something else does.
const unfold=d=>{const kept=d.lastChild;if(!kept||kept.nodeType!==8)return;const body=document.createElement('div');body.className='in';body.innerHTML=kept.data;kept.replaceWith(body)};
document.addEventListener('toggle',e=>{if(e.target.open)unfold(e.target)},true);
const said=(c,sel)=>[...c.querySelectorAll(sel)].map(r=>{const p=[...r.children].map(x=>x.textContent.trim());return p[0]+': '+p.slice(1).join(' ')});
const cardText=c=>{c.querySelectorAll('.bio,.kvbox').forEach(unfold);const parts=[nameOf(c)];
  const facts=said(c,'.facts>div');if(facts.length)parts.push(...facts);
  const sh=c.querySelector('.short');if(sh)parts.push('',sh.textContent.trim());
  const bio=[...c.querySelectorAll('.bio .part')].map(p=>p.children.length?[...p.children].map(x=>x.textContent.trim()).join(': '):p.textContent.trim());if(bio.length)parts.push('',...bio);
  const kv=said(c,'.kvbox .kv>div');if(kv.length)parts.push('',...kv);
  return parts.join('\n')};
document.addEventListener('click',e=>{
  const s=e.target.closest('summary');if(s){unfold(s.parentElement);return}
  const a=e.target.closest('.knows>a');if(a){const c=cardAt(a.hash);if(c){e.preventDefault();trail.push(a.closest('.card'));showBack();go(c)}return}
  const b=e.target.closest('.copybtn');if(!b)return;const txt=cardText(b.closest('.card'));
  const done=()=>{b.textContent='Copied!';setTimeout(()=>b.textContent='Copy card',1400)};
  if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(txt).then(done).catch(()=>fallbackCopy(txt,done))}else fallbackCopy(txt,done)});
const fallbackCopy=(txt,cb)=>{const a=document.createElement('textarea');a.value=txt;a.style.position='fixed';a.style.opacity='0';document.body.appendChild(a);a.select();try{document.execCommand('copy');cb()}catch(_){}document.body.removeChild(a)};
"""#
}
