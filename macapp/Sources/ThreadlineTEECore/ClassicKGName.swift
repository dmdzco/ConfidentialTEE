// ClassicKGName.swift — The names in the graph, for a search box (`ClassicKGHTMLRenderer.names(in:)`), and what its people share
// (`ClassicKGHTMLRenderer.shared(in:cityOf:)`).

package struct ClassicKGName: Sendable, Equatable, Identifiable {
    package let id: String
    package let name: String
    /// Other spellings, without the name itself.
    package let aliases: [String]
    /// PERSON, PLACE, SCHOOL, ORG, GROUP, ACTIVITY, EVENT, ITEM, PERIOD.
    package let type: String
    package let isOwner: Bool
    /// How much of the graph goes through it: the order of equally good matches.
    package let rank: Double
    /// Whether the People page has a card for it.
    package let hasProfile: Bool

    package init(id: String, name: String, aliases: [String] = [], type: String, isOwner: Bool = false, rank: Double = 0, hasProfile: Bool = true) {
        self.id = id
        self.name = name
        self.aliases = aliases
        self.type = type
        self.isOwner = isOwner
        self.rank = rank
        self.hasProfile = hasProfile
    }
}

/// A place, school, workplace, group or activity, and the people tied to it.
package struct ClassicKGShared: Sendable, Equatable, Identifiable {
    package let id: String
    package let name: String
    /// PLACE, SCHOOL, ORG, GROUP or ACTIVITY.
    package let type: String
    /// Entity ids, the owner's left out.
    package let people: Set<String>

    package init(id: String, name: String, type: String, people: Set<String>) {
        self.id = id
        self.name = name
        self.type = type
        self.people = people
    }
}
