// ClassicKGCard.swift — What one card of the Profiles page says beyond the graph's JSON.
//
// The host has already worked out what a person's card says. The Profiles page does not repeat those rules:
// it is handed one of these for each person and only draws it.

package struct ClassicKGCard: Sendable, Equatable {
    /// One labelled line. `date` stands soft at the end of the line.
    package struct Fact: Sendable, Equatable {
        package let label: String
        package let value: String
        package let date: String?

        package init(label: String, value: String, date: String? = nil) {
            self.label = label
            self.value = value
            self.date = date
        }
    }

    package struct CatchUp: Sendable, Equatable {
        package let prompt: String
        package let note: String?
        /// All of it, under the pointer, when the prompt is its first sentence.
        package let said: String

        package init(prompt: String, note: String?, said: String) {
            self.prompt = prompt
            self.note = note
            self.said = said
        }
    }

    /// Someone in a box. With an `id` that has a card on the page, the box is black and goes there.
    package struct Person: Sendable, Equatable {
        package let id: String?
        package let name: String

        package init(id: String?, name: String) {
            self.id = id
            self.name = name
        }
    }

    /// A row of boxes and the word it starts with ("Knows").
    package struct People: Sendable, Equatable {
        package let label: String
        package let people: [Person]

        package init(label: String, people: [Person]) {
            self.label = label
            self.people = people
        }
    }

    /// The bar chart, ready to draw: how tall and how dark each month stands.
    package struct Chart: Sendable, Equatable {
        package struct Bar: Sendable, Equatable {
            /// Points tall in a chart of `height`.
            package let tall: Double
            /// 0 for a quiet month, else 1 to 9.
            package let level: Int

            package init(tall: Double, level: Int) { (self.tall, self.level) = (tall, level) }
        }

        package struct Year: Sendable, Equatable {
            /// Where its January is, as a share of the width.
            package let at: Double
            package let name: String

            package init(at: Double, name: String) { (self.at, self.name) = (at, name) }
        }

        package let title: String
        /// Nil before the first month there is anything about.
        package let bars: [Bar?]
        package let height: Double
        /// How much of its month a bar takes.
        package let share: Double
        /// The months a line stands at.
        package let januaries: [Int]
        package let years: [Year]
        package let summary: String
        /// A soft line under the summary; `caption` says what a bar is, under the pointer.
        package let note: String
        package let caption: String
        /// The whole chart in words, for VoiceOver.
        package let spoken: String

        package init(title: String, bars: [Bar?], height: Double, share: Double, januaries: [Int], years: [Year], summary: String, note: String, caption: String, spoken: String) {
            self.title = title
            self.bars = bars
            self.height = height
            self.share = share
            self.januaries = januaries
            self.years = years
            self.summary = summary
            self.note = note
            self.caption = caption
            self.spoken = spoken
        }
    }

    /// Nil keeps the name the graph's JSON gives.
    package var name: String?
    /// The soft words under the name.
    package var aside: String?
    package var bio: String?
    package var facts: [Fact] = []
    /// A fact under the others and the chart, as wide as the card.
    package var wideFact: Fact?
    package var chart: Chart?
    package var catchUp: CatchUp?
    package var people: People?
    /// Lines for the folded details.
    package var moreFacts: [Fact] = []
    /// What the graph remembers about them, folded with the details.
    package var remembered: [Fact] = []

    package init() {}
}
