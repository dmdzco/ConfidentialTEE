// ClassicKGBiography — The longer biography a card opens up to under "Full biography", split into paragraphs and chapters.
import Foundation

/// A part of somebody's life with the owner, as the graph tells it.
package struct LocalGraphChapter: Sendable, Equatable {
    package let period: String
    package let title: String
    package let summary: String

    package init(period: String, title: String, summary: String) {
        self.period = period
        self.title = title
        self.summary = summary
    }
}

/// What the graph has to say about somebody at length: a description, a long text and chapters.
package struct LocalGraphStory: Sendable, Equatable {
    package let description: String?
    package let long: String?
    package let chapters: [LocalGraphChapter]

    package init(description: String?, long: String?, chapters: [LocalGraphChapter]) {
        self.description = description
        self.long = long
        self.chapters = chapters
    }
}

package struct ClassicKGBiography: Equatable, Sendable {
    package struct Paragraph: Equatable, Sendable {
        /// What the paragraph is about, when its text opens with a heading.
        package let label: String?
        package let text: String

        package init(label: String?, text: String) {
            self.label = label
            self.text = text
        }
    }

    package struct Chapter: Equatable, Sendable {
        /// Its dates as they stand before its title, on the same line: "(Oct 2018–Nov 2019)". Without a title they are the title.
        package var when: String { period.isEmpty || title.isEmpty ? period : "(\(period))" }

        package let period: String
        package let title: String
        package let paragraphs: [String]

        package init(period: String, title: String, paragraphs: [String]) {
            self.period = period
            self.title = title
            self.paragraphs = paragraphs
        }
    }

    /// The line on the card itself. With only a long text it is the first paragraph of that.
    package let short: String?
    /// Everything else, once: what the card already says and what is said twice is left out.
    package let paragraphs: [Paragraph]
    package let chapters: [Chapter]

    package var isEmpty: Bool { paragraphs.isEmpty && chapters.isEmpty }

    package init(given: String?, description: String?, long: String?, chapters: [LocalGraphChapter]) {
        func trimmed(_ text: String?) -> String { (text ?? "").trimmingCharacters(in: .whitespacesAndNewlines) }
        let given = trimmed(given), description = trimmed(description), whole = given.isEmpty ? description : given
        let parts = Self.paragraphs(whole)
        let long = Self.paragraphs(trimmed(long))
        // One line is said as it is, whatever it starts with.
        let line = whole.contains("\n") ? parts.first?.text : (whole.isEmpty ? long.first?.text : whole)
        short = line
        var said: Set<String> = [line ?? "", whole]
        paragraphs = (parts + Self.paragraphs(description) + long).filter { said.insert($0.text).inserted }
        self.chapters = chapters.compactMap { chapter in
            let paragraphs = chapter.summary.replacingOccurrences(of: "\r\n", with: "\n").components(separatedBy: "\n\n").map(trimmed).filter { !$0.isEmpty }
            return paragraphs.isEmpty ? nil : Chapter(period: trimmed(chapter.period), title: trimmed(chapter.title), paragraphs: paragraphs)
        }
    }

    private static let labels: Set<String> = [
        "Who", "Life", "Likes and habits", "Remember", "Lately", "Context",
        "Over time", "Together", "What", "Background", "Overview",
    ]

    private static func paragraphs(_ text: String) -> [Paragraph] {
        text.split(whereSeparator: \.isNewline).compactMap { rawLine in
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { return nil }
            if let colon = line.range(of: ": ") {
                let label = String(line[..<colon.lowerBound])
                if labels.contains(label) || label.hasPrefix("With ") || label.hasPrefix("For ") {
                    return Paragraph(label: label, text: String(line[colon.upperBound...]))
                }
            }
            return Paragraph(label: nil, text: line)
        }
    }
}
