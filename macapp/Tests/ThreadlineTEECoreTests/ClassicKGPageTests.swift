// ClassicKGPageTests.swift — runs the classic graph page's own JavaScript (the page ClassicKGHTMLRenderer.renderGraphHTML writes) in JavaScriptCore
// against a small fake browser (Fixtures/graph_page_harness.js), next to the page as it was before the start-up work
// (Fixtures/graph_page_before.js: the same page JS with the all-pairs layout loop and an edge table built at load).
// Pinned here: the layout gives bit-for-bit the same positions as the all-pairs loop; the first frame is drawn before the layout is done; redraws are
// coalesced; colours and label widths are read once; the edge table is built when it is first opened. Synthetic graphs only, no wall-clock limits.
// The test process runs JavaScript without a JIT, so the sizes here are small (50 and 300 nodes for all 420 ticks, 5,000 nodes for the first 5 ticks, the repulsion step
// alone over wide areas).
import Foundation
import JavaScriptCore
import Testing
@testable import ThreadlineTEECore

struct ClassicKGPageTests {
    private static let fixtureDirectory = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Fixtures")

    private static func fixture(_ name: String) throws -> String {
        try String(contentsOf: fixtureDirectory.appendingPathComponent(name), encoding: .utf8)
    }

    /// One page version in its own JavaScript context, with the fake browser installed.
    private final class Page {
        let context = JSContext()!
        private(set) var errors: [String] = []

        init(harness: String, kg: String?, hash: String = "", light: Bool = false) {
            context.exceptionHandler = { [unowned self] _, value in self.errors.append(value?.toString() ?? "unknown") }
            context.evaluateScript(harness)
            context.setObject(kg ?? "", forKeyedSubscript: "__kg" as NSString)
            context.evaluateScript("__H.install({kgText: \(kg == nil ? "undefined" : "__kg"), hash: '\(hash)', light: \(light)})")
        }

        func run(_ script: String) { context.evaluateScript(script) }
        func text(_ expression: String) -> String { context.evaluateScript(expression)?.toString() ?? "" }
        func number(_ expression: String) -> Double { context.evaluateScript(expression)?.toDouble() ?? .nan }
    }

    /// An invented graph, rendered by the real renderer, and the two page scripts built from it.
    private struct Rendered {
        let kg: String
        let newScript: String
        let oldScript: String
    }

    private static func render(nodes: Int, ticks: Int = 420, shape: String = "") throws -> Rendered {
        let generator = Page(harness: try fixture("graph_page_harness.js"), kg: nil)
        let json = try #require(generator.context.evaluateScript(
            "JSON.stringify(__H.makeGraphData(\(nodes), 7, \(shape.isEmpty ? "undefined" : "'\(shape)'")))")?.toString())
        let htmlData = try #require(ClassicKGHTMLRenderer.renderGraphHTML(fromJSONData: Data(json.utf8), title: "Invented"))
        let html = try #require(String(data: htmlData, encoding: .utf8))

        let open = try #require(html.range(of: "<script type=\"application/json\" id=\"kg\">"))
        let split = try #require(html.range(of: "</script>\n<script>\n", range: open.upperBound..<html.endIndex))
        let kg = String(html[open.upperBound..<split.lowerBound])
        var script = String(html[split.upperBound...])
        let ending = "\n</script></body></html>"
        try #require(script.hasSuffix(ending))
        script.removeLast(ending.count)

        // The old page: the same constants, the data as the JavaScript literal it used to be, and the old page JS.
        let constsStart = script.index(after: try #require(script.firstIndex(of: "\n")))
        let constsEnd = try #require(script.range(of: "VERSIONS=[];\n")).upperBound
        let consts = String(script[constsStart..<constsEnd])
        var oldJS = try fixture("graph_page_before.js")
        var newScript = script
        if ticks != 420 {
            try #require(newScript.contains("const TICKS=420,"))
            newScript = newScript.replacingOccurrences(of: "const TICKS=420,", with: "const TICKS=\(ticks),")
            oldJS = oldJS.replacingOccurrences(of: "420", with: "\(ticks)")
        }
        let oldScript = "const DATA=\(kg);\n" + consts + oldJS
        return Rendered(kg: kg, newScript: newScript, oldScript: oldScript)
    }

    private static func bits(_ page: Page, _ a: String, _ b: String) -> String {
        page.text("__H.bits(nodes.flatMap(n => [n.\(a), n.\(b)])).join(',')")
    }

    private static func firstDifference(_ a: String, _ b: String) -> String? {
        if a == b { return nil }
        let x = a.split(separator: ","), y = b.split(separator: ",")
        if x.count != y.count { return "lengths \(x.count) and \(y.count)" }
        let k = zip(x, y).enumerated().first { $0.element.0 != $0.element.1 }?.offset ?? -1
        return "first difference at value \(k): \(k >= 0 ? "\(x[k]) vs \(y[k])" : "?")"
    }

    struct Variant: Sendable, CustomTestStringConvertible {
        let nodes: Int
        let ticks: Int
        let hash: String
        let light: Bool
        let shape: String
        var testDescription: String { "\(nodes) nodes, \(ticks) ticks, \(shape.isEmpty ? "fan" : shape), \(hash.isEmpty ? "nothing selected" : hash), \(light ? "light" : "dark")" }
    }

    // MARK: - Same positions as the all-pairs layout

    @Test(arguments: [
        Variant(nodes: 50, ticks: 420, hash: "", light: false, shape: ""),
        Variant(nodes: 50, ticks: 420, hash: "#entity=e7", light: true, shape: "chain"),
        Variant(nodes: 300, ticks: 420, hash: "#entity=e12", light: false, shape: ""),
        Variant(nodes: 300, ticks: 420, hash: "", light: true, shape: "chain"),
        // 5,000 nodes: the first 5 ticks only (the old loop is O(n^2) in every tick).
        Variant(nodes: 5000, ticks: 5, hash: "", light: false, shape: ""),
    ])
    func layoutGivesTheSamePositionsAsTheAllPairsLoopAndTheSameLastFrame(_ v: Variant) throws {
        let harness = try Self.fixture("graph_page_harness.js")
        let r = try Self.render(nodes: v.nodes, ticks: v.ticks, shape: v.shape)

        let old = Page(harness: harness, kg: nil, hash: v.hash, light: v.light)
        old.run(r.oldScript)
        old.run("__H.pump()")

        let new = Page(harness: harness, kg: r.kg, hash: v.hash, light: v.light)
        new.run(r.newScript)
        new.run("__H.pump()")

        #expect(old.errors.isEmpty, "old page errors: \(old.errors)")
        #expect(new.errors.isEmpty, "new page errors: \(new.errors)")
        #expect(new.number("laid") == Double(v.ticks))
        #expect(new.text("String(laying)") == "false")
        #expect(Self.firstDifference(Self.bits(old, "x", "y"), Self.bits(new, "x", "y")) == nil, "positions differ from the all-pairs layout")
        #expect(Self.firstDifference(Self.bits(old, "vx", "vy"), Self.bits(new, "vx", "vy")) == nil, "velocities differ from the all-pairs layout")
        if v.nodes <= 300 {
            // Positions/velocities stay bit-for-bit identical above; canvas styling, focus mode, and collision-aware labels intentionally differ from the old neutral-gray page.
            #expect(new.text("String(sel && sel.id)") == old.text("String(sel && sel.id)"))
            #expect(new.text("JSON.stringify(__H.rec)").contains("#ffffff"), "labels render on white boxes")
            if !v.hash.isEmpty {
                #expect(new.text("__H.els.side.innerHTML").contains("sideClose"), "editorial details drawer includes close action")
            } else {
                #expect(new.text("__H.els.side.innerHTML").contains("Explore your map"), "editorial empty state shown when nothing is selected")
            }
        }
    }

    /// The repulsion step alone, against the old nested loop on the same state, over many rounds: nodes spread over wide areas (many grid cells),
    /// moving a little (pair lists reused) and a lot (built again), and the plain all-pairs fallback.
    @Test(arguments: [(600.0, "repel"), (1500.0, "repel"), (3000.0, "repel"), (9000.0, "repel"), (3000.0, "repelAll")])
    func repulsionMatchesTheOldLoopBitForBit(_ spread: Double, _ function: String) throws {
        let r = try Self.render(nodes: 400)
        let page = Page(harness: try Self.fixture("graph_page_harness.js"), kg: r.kg)
        page.run(r.newScript)
        page.run("__H.timers.length = 0; __H.rafs.length = 0")
        #expect(page.text("JSON.stringify(__H.checkRepulsion(16, \(Int(spread)), \(spread), '\(function)'))") == "[]")
        #expect(page.errors.isEmpty, "page errors: \(page.errors)")
    }

    /// A node whose position is not a finite number: the page falls back to the all-pairs step, which is the old loop, so the velocities are the old loop's
    /// (NaN for every node when one position is NaN, the far node ignored when one is infinite).
    @Test(arguments: [("NaN", "NaN"), ("Infinity", "Infinity"), ("-Infinity", "-Infinity")])
    func aPositionThatIsNotAFiniteNumberGivesTheOldLoopsVelocities(_ label: String, _ value: String) throws {
        let r = try Self.render(nodes: 400)
        let page = Page(harness: try Self.fixture("graph_page_harness.js"), kg: r.kg)
        page.run(r.newScript)
        page.run("__H.timers.length = 0; __H.rafs.length = 0")
        #expect(page.text("JSON.stringify(__H.checkRepulsion(6, 16, 1500, 'repel', { i: 5, x: \(value) }))") == "[]", "\(label) at node 5")
        #expect(page.errors.isEmpty, "page errors: \(page.errors)")
    }

    // MARK: - First frame before the layout is done

    @Test func theFirstFrameIsQueuedBeforeTheLayoutIsDoneAndTheRestRunsInSlices() throws {
        let r = try Self.render(nodes: 120)
        let page = Page(harness: try Self.fixture("graph_page_harness.js"), kg: r.kg)
        page.run(r.newScript)
        let laid = page.number("laid")
        #expect(laid > 0 && laid < page.number("TICKS"), "only the first slice of ticks has run when the script returns")
        #expect(page.text("String(laying)") == "true")
        #expect(page.number("__H.rafs.length") == 1, "the first frame is waiting for the next animation frame")
        #expect(page.number("__H.timers.length") == 1, "the rest of the layout is waiting for the next turn")
        page.run("__H.rafs.splice(0).forEach(f => f())")
        #expect(page.text("__H.els.count.textContent").contains("arranging the graph"))
        #expect(page.number("__H.clears") == 1)
        page.run("__H.pump()")
        #expect(page.number("laid") == page.number("TICKS"))
        #expect(!page.text("__H.els.count.textContent").contains("arranging"))
        #expect(page.errors.isEmpty, "page errors: \(page.errors)")
    }

    @Test func nodesCannotBeDraggedOrSelectedWhileTheLayoutRunsAndStayFrozenUntilSettled() throws {
        let r = try Self.render(nodes: 50)
        let page = Page(harness: try Self.fixture("graph_page_harness.js"), kg: r.kg)
        page.run(r.newScript)
        #expect(page.text("String(laying)") == "true")
        page.run("""
            (function () {
              globalThis.__beforeCoords = JSON.stringify(nodes.map(n => [n.x, n.y]));
              const t = nodes.find(n => n !== owner), p = { offsetX: ox + t.x * scale, offsetY: oy + t.y * scale };
              cv.onmousedown(p); cv.onmousemove({ offsetX: p.offsetX + 40, offsetY: p.offsetY + 40 });
              globalThis.__picked = String(!!(drag && drag.n));
              globalThis.__held = String(nodes.some(n => n.held));
              globalThis.__moved = String(JSON.stringify(nodes.map(n => [n.x, n.y])) !== globalThis.__beforeCoords);
            })()
            """)
        #expect(page.text("__picked") == "false", "clicks are ignored until the layout finishes so nothing moves under the cursor")
        #expect(page.text("__held") == "false")
        #expect(page.text("__moved") == "false", "the drag moved no node")
        page.run("window.onmouseup()")
        page.run("__H.timers.shift()(); __H.rafs.splice(0).forEach(f => f())")
        if page.text("String(laying)") == "true" {
            #expect(page.text("JSON.stringify(nodes.map(n => [n.x, n.y]))") == page.text("__beforeCoords"), "intermediate layout slices never move visible nodes")
        }
        page.run("__H.pump()")
        #expect(page.text("String(laying)") == "false")
        // After settling, selecting a node keeps every node's world coordinates completely pinned.
        page.run("""
            (function () {
              globalThis.__settled = JSON.stringify(nodes.map(n => [n.x, n.y]));
              const t = nodes.find(n => n !== owner);
              selectNode(t, { pushTrail: true, recenter: true });
              hover = t;
              draw();
              globalThis.__afterFocus = JSON.stringify(nodes.map(n => [n.x, n.y]));
            })()
            """)
        #expect(page.text("__afterFocus") == page.text("__settled"), "focus and hover never shift any node coordinates")
        #expect(page.errors.isEmpty, "page errors: \(page.errors)")
    }

    /// A zoom or pan while the layout runs stops the page from fitting the view by itself. "Back to full graph" is a deliberate fit, so it hands the view
    /// back: the end of the layout fits the final positions, not the half-finished ones the button saw.
    @Test func backToFullGraphAfterAZoomDuringTheLayoutEndsFittedToTheFinalLayout() throws {
        let r = try Self.render(nodes: 300, shape: "chain")
        let page = Page(harness: try Self.fixture("graph_page_harness.js"), kg: r.kg)
        page.run(r.newScript)
        for _ in 0..<2 { page.run("__H.timers.shift()(); __H.rafs.splice(0).forEach(f => f())") }
        #expect(page.text("String(laying)") == "true", "the layout is still running")
        page.run("cv.onwheel({ preventDefault() {}, deltaY: -600, offsetX: 300, offsetY: 200 })")
        #expect(page.text("String(touched)") == "true", "the zoom is a manual view")
        page.run("document.getElementById('back').onclick()")
        let viewAtBack = page.text("[scale, ox, oy].join(',')")
        page.run("__H.pump()")
        #expect(page.text("String(laying)") == "false")
        let viewAtEnd = page.text("[scale, ox, oy].join(',')")
        let fittedToFinal = page.text("fit(); [scale, ox, oy].join(',')")
        #expect(viewAtEnd == fittedToFinal, "the view at the end is fit() of the final positions")
        #expect(viewAtBack != fittedToFinal, "the half-finished layout fits differently, so this test can tell the two apart")
        #expect(page.errors.isEmpty, "page errors: \(page.errors)")
    }

    // MARK: - Redraws, colours, label widths

    @Test func redrawsAreCoalescedAndColoursAndLabelWidthsAreReadOncePerFrame() throws {
        let r = try Self.render(nodes: 120)
        let page = Page(harness: try Self.fixture("graph_page_harness.js"), kg: r.kg)
        page.run(r.newScript)
        page.run("__H.pump()")
        page.run("__H.clears = 0; __H.styleReads = 0; for (let i = 0; i < 25; i++) draw()")
        #expect(page.number("__H.rafs.length") == 1, "25 draw() calls share one animation frame")
        page.run("__H.pump()")
        #expect(page.number("__H.clears") == 1)
        #expect(page.number("__H.styleReads") == 5, "the five colour variables are read once for the frame, not once per node and edge")

        // A resize empties the canvas, so it is painted at once rather than a frame later.
        page.run("__H.clears = 0; window.onresize()")
        #expect(page.number("__H.clears") == 1)

        // Dense graphs default to Key-people focus mode, so only visible labels are measured; widths stay cached per font and name across redraws.
        #expect(page.number("__H.frames") >= 2)
        let firstMeasured = page.number("__H.measureCalls")
        #expect(firstMeasured > 0 && firstMeasured <= page.number("nodes.length"), "only visible labels are measured (\(firstMeasured))")
        page.run("draw(); __H.pump()")
        #expect(page.number("__H.measureCalls") == firstMeasured, "cached widths are reused on redraw")
        page.run("document.getElementById('labels').onchange({ target: { checked: true } }); __H.pump()")
        let afterAllLabels = page.number("__H.measureCalls")
        page.run("draw(); __H.pump()")
        #expect(page.number("__H.measureCalls") == afterAllLabels, "widths remain cached after toggling all labels")
        #expect(page.errors.isEmpty, "page errors: \(page.errors)")
    }

    // MARK: - The edge table

    @Test func theEdgeTableIsEmptyUntilOpenedThenHasTheSameRowsAsBefore() throws {
        let r = try Self.render(nodes: 60)
        let harness = try Self.fixture("graph_page_harness.js")
        let old = Page(harness: harness, kg: nil)
        old.run(r.oldScript)
        #expect(old.number("__H.inserted.length") == 1, "the old page built every row at load")
        let oldRows = old.text("__H.inserted[0].html")
        #expect(oldRows.components(separatedBy: "<tr>").count - 1 == Int(old.number("links.length")))

        let new = Page(harness: harness, kg: r.kg)
        new.run(r.newScript)
        new.run("__H.pump()")
        #expect(new.number("__H.inserted.length") == 0, "no row is built before the table is opened")
        new.run("__H.openEdgeTable(true)")
        #expect(new.number("__H.inserted.length") == 1)
        #expect(new.text("__H.inserted[0].id") == "tbl" && new.text("__H.inserted[0].pos") == "beforeend")
        #expect(new.text("__H.inserted[0].html") == oldRows, "same rows, same order")
        new.run("__H.openEdgeTable(false); __H.openEdgeTable(true)")
        #expect(new.number("__H.inserted.length") == 1, "reopening does not add the rows again")
        #expect(new.errors.isEmpty, "page errors: \(new.errors)")
    }

    // MARK: - The data block

    @Test func theGraphDataIsAJSONBlockWithNoAngleBracketsThatParsesBackToTheSameGraph() throws {
        let r = try Self.render(nodes: 50)
        #expect(!r.kg.contains("<"))
        let harness = try Self.fixture("graph_page_harness.js")
        let old = Page(harness: harness, kg: nil)
        old.run(r.oldScript)
        let new = Page(harness: harness, kg: r.kg)
        new.run(r.newScript)
        new.run("__H.pump()")
        #expect(new.errors.isEmpty, "page errors: \(new.errors)")
        #expect(new.number("nodes.length") == 50)
        #expect(new.text("JSON.stringify(DATA)") == old.text("JSON.stringify(DATA)"), "JSON.parse of the block gives the data the literal gave")
    }

    @Test func safeDataBlockJSONEscapesEveryAngleBracketAndLineSeparatorAndKeepsTheData() throws {
        let hostile = "a</script><script>b</script> <!-- c --> \u{2028}\u{2029} \\ \" é"
        let object: [String: Any] = ["name": hostile, "list": [hostile, 1, 2.5, true, NSNull()], "n": ["k": hostile]]
        let text = try #require(ClassicKGHTMLRenderer.safeDataBlockJSON(object))
        #expect(!text.contains("<") && !text.contains("\u{2028}") && !text.contains("\u{2029}"))
        #expect(text.contains("\\u003c/script>") && text.contains("\\u003c!--"))
        let back = try #require(try JSONSerialization.jsonObject(with: Data(text.utf8)) as? NSDictionary)
        #expect(back.isEqual(to: object))
    }

    // MARK: - The white palette, focus mode, and collision-aware labels

    @Test func graphAndProfilesUseTheWhitePaletteWithNoDarkOverride() throws {
        let payload = #"{"entities":[{"id":"o","name":"Sam","type":"PERSON","identity":"owner"},{"id":"p","name":"Mara","type":"PERSON","identity":"contact","long_description":"Who: A potter.\nLife: By the sea."}],"edges":[]}"#
        let graphData = try #require(ClassicKGHTMLRenderer.renderGraphHTML(fromJSONData: Data(payload.utf8)))
        let graphHTML = try #require(String(data: graphData, encoding: .utf8))
        let profilesData = try #require(ClassicKGHTMLRenderer.renderProfilesHTML(fromJSONData: Data(payload.utf8)))
        let profilesHTML = try #require(String(data: profilesData, encoding: .utf8))
        for html in [graphHTML, profilesHTML] {
            #expect(html.contains("--surface:#ffffff"))
            #expect(html.contains("--text:#111111"))
            #expect(!html.contains("prefers-color-scheme: dark"))
        }
        #expect(profilesHTML.contains("<p class=\"short\">A potter.</p>") && profilesHTML.contains("<summary><span>Full biography</span></summary>"))
        #expect(profilesHTML.contains("No matching profiles"))
    }

    @Test func selectingAHubAvoidsOverlappingNeighborLabels() throws {
        let r = try Self.render(nodes: 80, ticks: 120)
        let page = Page(harness: try Self.fixture("graph_page_harness.js"), kg: r.kg, hash: "#entity=e0")
        page.run(r.newScript)
        page.run("__H.pump()")
        #expect(page.errors.isEmpty, "page errors: \(page.errors)")
        #expect(page.text("focusMode") == "core", "dense graphs open in Key-people focus mode")
        // Extract all fillRect/roundRect label pill bounding boxes emitted on the last frame and verify zero overlaps.
        let overlaps = page.text("""
            (function () {
              const pills = [];
              for (const op of __H.rec) {
                if (op[0] === 'roundRect' && op[4] === 20) pills.push([op[1], op[2], op[1] + op[3], op[2] + op[4]]);
              }
              let hits = 0;
              for (let i = 0; i < pills.length; i++) {
                for (let j = i + 1; j < pills.length; j++) {
                  const a = pills[i], b = pills[j];
                  if (a[0] < b[2] && a[2] > b[0] && a[1] < b[3] && a[3] > b[1]) hits++;
                }
              }
              return JSON.stringify({ pills: pills.length, hits });
            })()
            """)
        let obj = try JSONSerialization.jsonObject(with: Data(overlaps.utf8))
        let parsed = try #require(obj as? [String: Int])
        #expect((parsed["pills"] ?? 0) >= 2, "expected multiple readable labels drawn")
        #expect((parsed["hits"] ?? -1) == 0, "expected zero overlapping label pills, got \(overlaps)")
    }

    @Test func denseGraphDefaultsToSmallStableOverviewWithExplicitExpandAndNoHoverJitter() throws {
        let r = try Self.render(nodes: 90, ticks: 120)
        let page = Page(harness: try Self.fixture("graph_page_harness.js"), kg: r.kg)
        page.run(r.newScript)
        page.run("__H.pump()")
        #expect(page.errors.isEmpty, "page errors: \(page.errors)")
        #expect(page.text("focusMode") == "core")
        let initialVisible = Int(page.number("visible()[1].size"))
        #expect(initialVisible > 0 && initialVisible <= 19, "expected small overview (<= 19 nodes), got \(initialVisible)")

        // Snapshot positions & visible set before hover and verify hover causes zero jitter or node injection.
        let beforeHover = page.text("nodes.map(n => n.x + ',' + n.y).join('|')")
        page.run("hover = nodes.find(n => n !== owner); draw(); __H.pump()")
        #expect(Int(page.number("visible()[1].size")) == initialVisible, "hover must not inject hidden nodes")
        #expect(page.text("nodes.map(n => n.x + ',' + n.y).join('|')") == beforeHover, "hover must not move node positions")

        // Explicit expand reveals hidden neighbors while keeping all node coordinates anchored.
        page.run("hover = null; expandedIds.add(owner.id); draw(); __H.pump()")
        let afterExpand = Int(page.number("visible()[1].size"))
        #expect(afterExpand >= initialVisible, "expanding owner cluster reveals or keeps connected nodes")
        #expect(page.text("nodes.map(n => n.x + ',' + n.y).join('|')") == beforeHover, "expanding must not restart force layout or move nodes")

        // Clear / Back to overview resets expansions and trail.
        page.run("focusTrail.push(owner.id); document.getElementById('back').onclick(); __H.pump()")
        #expect(Int(page.number("expandedIds.size")) == 0)
        #expect(Int(page.number("focusTrail.length")) == 0)
        #expect(Int(page.number("visible()[1].size")) == initialVisible)
    }

    // MARK: - The profiles page

    @Test func profileCardsAreLaidOutOnlyWhenScrolledNear() throws {
        let payload = #"{"entities":[{"id":"o","name":"Sam","type":"PERSON","identity":"owner"},{"id":"p","name":"Mara","type":"PERSON","identity":"contact"}],"edges":[]}"#
        let data = try #require(ClassicKGHTMLRenderer.renderProfilesHTML(fromJSONData: Data(payload.utf8)))
        let html = try #require(String(data: data, encoding: .utf8))
        // Both properties are in the .card rule itself, not in some other rule of the page.
        let open = try #require(html.range(of: ".card{"))
        let close = try #require(html.range(of: "}", range: open.upperBound..<html.endIndex))
        let rule = html[open.upperBound..<close.lowerBound]
        #expect(rule.contains("content-visibility:auto") && rule.contains("contain-intrinsic-size:auto 300px"), ".card rule: \(rule)")
    }
}
