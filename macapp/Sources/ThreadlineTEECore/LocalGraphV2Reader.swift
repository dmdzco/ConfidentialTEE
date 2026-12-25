// LocalGraphV2Reader.swift — Read-only local SQLite3 reader for decrypted
// Schema v2 `graph.db` (`SERVING_TABLES_V2`) artifacts on Mac.
//
// Zero network access, zero writes to the database, zero references to chat.db.
import Foundation
import SQLite3

public enum LocalGraphV2Error: Error, Equatable, Sendable {
    case invalidSQLiteHeader
    case openFailed(String)
    case queryFailed(String)
    case missingRequiredTables([String])
    case unsupportedSchemaVersion(String)
    case integrityCheckFailed(String)
    case sourceChanged
    /// SQLite had no room to work in (the disk, or the account's quota on it, is full): a sort it was running could not write its temporary file.
    case diskFull
}

public struct LocalGraphV2Summary: Sendable, Equatable {
    public let tables: [String]
    public let schemaVersion: String?
    public let rowCounts: [String: Int64]

    public init(tables: [String], schemaVersion: String?, rowCounts: [String: Int64]) {
        self.tables = tables
        self.schemaVersion = schemaVersion
        self.rowCounts = rowCounts
    }
}

public struct LocalGraphV2Row: Sendable, Equatable, Identifiable {
    public let id: Int
    public let columns: [String]
    public let values: [String: String]

    public init(id: Int, columns: [String], values: [String: String]) {
        self.id = id
        self.columns = columns
        self.values = values
    }
}

public struct LocalGraphPersonCard: Sendable, Equatable {
    public let egoRelRoles: String
    public let isFriend: Bool
    public let isFamily: Bool
    public let familyQualifier: String?
    public let isCoworker: Bool
    public let hasActiveRomantic: Bool
    public let hasEndedRomanticWithEgo: Bool
    public let isUnresolvedHandle: Bool
    public let currentCity: String?
    public let currentWork: String?
    public let currentSchool: String?
    public package(set) var currentPartner: String?
    public package(set) var currentPartnerStatus: String?
    public let topInterests: [String]
    public package(set) var activeMutuals: [String]
    public let birthdayMMDD: String?
    public let birthdayLabel: String?
    public let allergies: [String]
    public let shortBio: String?
    public let latelyText: String?
    public let latelyAsOfYM: String?
    public let compactCardMarkdown: String
    public let facetsJSON: String

    public init(
        egoRelRoles: String,
        isFriend: Bool,
        isFamily: Bool,
        familyQualifier: String?,
        isCoworker: Bool,
        hasActiveRomantic: Bool,
        hasEndedRomanticWithEgo: Bool,
        isUnresolvedHandle: Bool,
        currentCity: String?,
        currentWork: String?,
        currentSchool: String?,
        currentPartner: String?,
        currentPartnerStatus: String?,
        topInterests: [String],
        activeMutuals: [String],
        birthdayMMDD: String?,
        birthdayLabel: String?,
        allergies: [String],
        shortBio: String?,
        latelyText: String?,
        latelyAsOfYM: String?,
        compactCardMarkdown: String,
        facetsJSON: String
    ) {
        self.egoRelRoles = egoRelRoles
        self.isFriend = isFriend
        self.isFamily = isFamily
        self.familyQualifier = familyQualifier
        self.isCoworker = isCoworker
        self.hasActiveRomantic = hasActiveRomantic
        self.hasEndedRomanticWithEgo = hasEndedRomanticWithEgo
        self.isUnresolvedHandle = isUnresolvedHandle
        self.currentCity = currentCity
        self.currentWork = currentWork
        self.currentSchool = currentSchool
        self.currentPartner = currentPartner
        self.currentPartnerStatus = currentPartnerStatus
        self.topInterests = topInterests
        self.activeMutuals = activeMutuals
        self.birthdayMMDD = birthdayMMDD
        self.birthdayLabel = birthdayLabel
        self.allergies = allergies
        self.shortBio = shortBio
        self.latelyText = latelyText
        self.latelyAsOfYM = latelyAsOfYM
        self.compactCardMarkdown = compactCardMarkdown
        self.facetsJSON = facetsJSON
    }
}

public struct LocalGraphPerson: Sendable, Equatable, Identifiable {
    public let id: String
    public let name: String
    public let tier: String?
    public let identityKind: String
    public let isGlobal: Bool
    public let pagerank: Double
    public let closenessScore: Double
    public let friendPagerankPct: Int?
    public let bio: String?
    public let relationshipCount: Int
    public let messageCount: Int
    public package(set) var card: LocalGraphPersonCard?
    /// Their long biography and its chapters. Nil in the compact list (`loadAskPeople`).
    package var story: LocalGraphStory?

    public init(
        id: String,
        name: String,
        tier: String?,
        identityKind: String,
        isGlobal: Bool,
        pagerank: Double,
        closenessScore: Double,
        friendPagerankPct: Int?,
        bio: String?,
        relationshipCount: Int,
        messageCount: Int,
        card: LocalGraphPersonCard?
    ) {
        self.id = id
        self.name = name
        self.tier = tier
        self.identityKind = identityKind
        self.isGlobal = isGlobal
        self.pagerank = pagerank
        self.closenessScore = closenessScore
        self.friendPagerankPct = friendPagerankPct
        self.bio = bio
        self.relationshipCount = relationshipCount
        self.messageCount = messageCount
        self.card = card
    }
}

public struct LocalGraphEdge: Sendable, Equatable, Identifiable {
    public let id: String
    public let otherID: String
    public let otherName: String
    public let predicate: String
    public let qualifier: String?
    public let direction: String
    public let status: String
    public let fromDate: String?
    public let toDate: String?
    public let seenCount: Int
    public let summary: String?

    public init(
        id: String,
        otherID: String,
        otherName: String,
        predicate: String,
        qualifier: String?,
        direction: String,
        status: String,
        fromDate: String?,
        toDate: String?,
        seenCount: Int,
        summary: String?
    ) {
        self.id = id
        self.otherID = otherID
        self.otherName = otherName
        self.predicate = predicate
        self.qualifier = qualifier
        self.direction = direction
        self.status = status
        self.fromDate = fromDate
        self.toDate = toDate
        self.seenCount = seenCount
        self.summary = summary
    }
}

public struct LocalGraphEpisodeParticipant: Sendable, Equatable {
    public let entityID: String?
    public let name: String

    public init(entityID: String?, name: String) {
        self.entityID = entityID
        self.name = name
    }
}

public struct LocalGraphEpisode: Sendable, Equatable, Identifiable {
    public let id: String
    public let title: String
    /// The stored title is used for matching before the title is presented to the reader.
    package let canonicalTitle: String
    public let summary: String?
    public let period: String?
    public let startDate: String?
    public let endDate: String?
    public let kind: String
    public let status: String
    public let valence: String
    public let ownerAttended: Bool
    public let vividnessScore: Double
    public let participantNames: [String]
    public let placeNames: [String]
    public let participantReferences: [LocalGraphEpisodeParticipant]

    public init(
        id: String,
        title: String,
        summary: String?,
        period: String?,
        startDate: String?,
        endDate: String?,
        kind: String,
        status: String,
        valence: String,
        ownerAttended: Bool,
        vividnessScore: Double,
        participantNames: [String],
        placeNames: [String],
        participantReferences: [LocalGraphEpisodeParticipant] = [],
        canonicalTitle: String? = nil
    ) {
        self.id = id
        self.title = title
        self.canonicalTitle = canonicalTitle ?? title
        self.summary = summary
        self.period = period
        self.startDate = startDate
        self.endDate = endDate
        self.kind = kind
        self.status = status
        self.valence = valence
        self.ownerAttended = ownerAttended
        self.vividnessScore = vividnessScore
        self.participantNames = participantNames
        self.placeNames = placeNames
        self.participantReferences = participantReferences
    }
}

/// Somebody who is or was a romantic partner of the owner. Not certain: the graph itself has a doubt.
package struct LocalGraphOwnerPartner: Sendable, Equatable {
    package let id: String
    /// The name the graph shows, and every other one it has for them: nicknames, a name from before.
    package let name: String
    package let otherNames: [String]
    package let isCertain: Bool

    package init(id: String, name: String, otherNames: [String] = [], isCertain: Bool = true) {
        (self.id, self.name, self.otherNames, self.isCertain) = (id, name, otherNames, isCertain)
    }
}

/// Who is or was a partner of the owner, and the names of their family (`LocalGraphV2Reader.loadOwnerPartners`).
package struct LocalGraphOwnerPartners: Sendable, Equatable {
    package let partners: [LocalGraphOwnerPartner]
    package let family: Set<String>
    /// The names the graph shows for everybody else: whoever has one of them is somebody it knows, and no partner.
    package let others: Set<String>
    /// The names of people the graph pages do not show (`loadHiddenPeople`).
    package let hidden: Set<String>

    package init(partners: [LocalGraphOwnerPartner], family: Set<String> = [], others: Set<String> = [], hidden: Set<String> = []) {
        (self.partners, self.family, self.others, self.hidden) = (partners, family, others, hidden)
    }
}

/// One month with a one-to-one conversation on record, and how long that month's note is. The length says how much was noted,
/// not how many messages were sent: the graph keeps no message counts by month.
package struct LocalGraphContactMonth: Sendable, Equatable {
    package let ym: String
    package let noteLength: Int

    package init(ym: String, noteLength: Int) {
        self.ym = ym
        self.noteLength = noteLength
    }
}

/// The months one person and the owner talked, oldest first, and the first and last month the whole record covers.
package struct LocalGraphContactHistory: Sendable, Equatable {
    package let months: [LocalGraphContactMonth]
    /// Nil when only the months themselves are known.
    package let recordStartYM: String?
    package let recordEndYM: String
    /// Messages by month ("2026-03"), both sides. The graph has none: the app counts them. Nil when it could not.
    package var messages: [String: Int]?

    package init(months: [LocalGraphContactMonth], recordStartYM: String? = nil, recordEndYM: String) {
        self.months = months
        self.recordStartYM = recordStartYM
        self.recordEndYM = recordEndYM
    }
}

/// How many months one person and the owner talked, and the last of them.
package struct LocalGraphContactSpan: Sendable, Equatable {
    package let monthCount: Int
    package let lastYM: String

    package init(monthCount: Int, lastYM: String) {
        self.monthCount = monthCount
        self.lastYM = lastYM
    }
}

package struct LocalGraphEventParticipant: Sendable, Equatable, Hashable {
    package let entityID: String
    package let name: String
    package let date: String?
    package let status: String

    package init(entityID: String, name: String, date: String?, status: String) {
        self.entityID = entityID
        self.name = name
        self.date = date
        self.status = status
    }
}

package struct LocalGraphEvent: Sendable, Equatable, Identifiable {
    package let id: String
    package let title: String
    package let note: String?
    package let date: String?
    package let status: String
    package let ownerAttended: Bool
    package var participantReferences: [LocalGraphEventParticipant]
    package let placeNames: [String]

    package var participantNames: [String] { participantReferences.map(\.name) }

    package init(
        id: String, title: String, note: String?, date: String?, status: String,
        ownerAttended: Bool, participantReferences: [LocalGraphEventParticipant], placeNames: [String]
    ) {
        self.id = id
        self.title = title
        self.note = note
        self.date = date
        self.status = status
        self.ownerAttended = ownerAttended
        self.participantReferences = participantReferences
        self.placeNames = placeNames
    }
}

public struct LocalGraphPlace: Sendable, Equatable, Identifiable {
    public let id: String
    public let displayName: String
    public let metroName: String?
    public let granularity: String
    public let role: String?
    public let peopleCount: Int

    public init(
        id: String,
        displayName: String,
        metroName: String?,
        granularity: String,
        role: String?,
        peopleCount: Int
    ) {
        self.id = id
        self.displayName = displayName
        self.metroName = metroName
        self.granularity = granularity
        self.role = role
        self.peopleCount = peopleCount
    }
}

/// A place where people live now, and who they are: the graph's own residence ties (`person_places`, one current residence per person).
public struct LocalGraphPlaceResidents: Sendable, Equatable, Identifiable {
    /// `places_geo.place_id`, which is also the entity id of the place's node on the classic graph page (`byId` there).
    public let id: String
    public let displayName: String
    public let metroName: String?
    /// The people who live there, in id order. The owner never has a residence row; callers still leave them out.
    public package(set) var personIDs: [String]
    /// Whether the classic graph page has a node under `id` (the entity exists and is not one of the statuses the page drops).
    public let hasGraphNode: Bool

    public init(id: String, displayName: String, metroName: String?, personIDs: [String], hasGraphNode: Bool) {
        self.id = id
        self.displayName = displayName
        self.metroName = metroName
        self.personIDs = personIDs
        self.hasGraphNode = hasGraphNode
    }
}

public struct LocalGraphAttribute: Sendable, Equatable, Identifiable {
    public let id: String
    public let entityID: String
    public let kind: String
    public let value: String
    public let observedYM: String?
    public let status: String
}

/// Stops a statement that has run for longer than reading any real graph takes, so that no file can keep the app busy for ever: the read
/// fails like any other. It counts the processor time of the reading thread, so a slow disk, a busy Mac or a Mac that slept does not use it up.
final class StatementLimit: @unchecked Sendable {
    private var nanoseconds: UInt64
    private var wasReached = false
    private let lock = NSLock()
    private var running: [UnsafeMutableRawPointer: (thread: pthread_t, start: UInt64)] = [:]

    /// Has to outlive the connection's last statement.
    init(_ db: OpaquePointer, seconds: Double) {
        nanoseconds = UInt64(seconds * 1_000_000_000)
        let context = Unmanaged.passUnretained(self).toOpaque()
        sqlite3_trace_v2(db, UInt32(SQLITE_TRACE_STMT | SQLITE_TRACE_PROFILE), { event, context, statement, _ in
            guard let context, let statement else { return 0 }
            let limit = Unmanaged<StatementLimit>.fromOpaque(context).takeUnretainedValue()
            limit.note(statement, isStart: event == UInt32(SQLITE_TRACE_STMT))
            return 0
        }, context)
        sqlite3_progress_handler(db, 1_000, { context in
            guard let context else { return 0 }
            return Unmanaged<StatementLimit>.fromOpaque(context).takeUnretainedValue().isOver ? 1 : 0
        }, context)
    }

    private func note(_ statement: UnsafeMutableRawPointer, isStart: Bool) {
        lock.lock()
        defer { lock.unlock() }
        running[statement] = isStart ? (pthread_self(), clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID)) : nil
    }

    /// Statements inside a statement (a search table reads its own tables) count toward the one the app started. No build makes a file that
    /// gets here, so what is read from it after that gets a tenth of the time: one read after another must not add up to minutes.
    private var isOver: Bool {
        lock.lock()
        defer { lock.unlock() }
        let now = clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID), thread = pthread_self()
        guard running.values.contains(where: { $0.thread == thread && now > $0.start && now - $0.start > nanoseconds }) else { return false }
        if !wasReached { (wasReached, nanoseconds) = (true, nanoseconds / 10) }
        return true
    }
}

/// Read-only handle to a decrypted Schema v2 `graph.db` file. SQLite serializes calls on the FULLMUTEX
/// connection, statements are confined to each call, and the handle is released only after its last owner.
public final class LocalGraphV2Reader: @unchecked Sendable {
    private var db: OpaquePointer?
    /// Held while the handle is closed, and by background work for as long as it reads (`whileOpen`). Recursive, so one read may call another.
    private let closeLock = NSRecursiveLock()
    private let temporaryURL: URL?
    private let sourceURL: URL
    private let sourceIdentity: FileIdentity?
    private let dataVersion: Int32?
    private let statementLimit: StatementLimit

    /// Explicitly closes the SQLite handle before replacing the underlying file.
    public func close() {
        closeLock.lock()
        defer { closeLock.unlock() }
        let handle = db
        db = nil
        if let handle {
            sqlite3_close(handle)
        }
    }

    /// Runs reads that happen away from the thread that calls `close()`. The handle stays open until `body` returns: a close from another
    /// thread waits for it, and a read that starts after the close finds the database closed instead of a freed handle.
    public func whileOpen<T>(_ body: () throws -> T) rethrows -> T {
        closeLock.lock()
        defer { closeLock.unlock() }
        return try body()
    }

    /// How long one statement may run, by the size of the file: 5 seconds and one more for every 20 MB, at most 30. Reading a real graph takes
    /// longer the larger it is: the slowest statement took under 4 seconds in a debug build, on an invented graph of 850 MB with 100,000 people
    /// (a result may be 512 MB at most). What is left over is for slower Macs, and a small file cannot ask for the time of a large one.
    static func statementSeconds(bytes: UInt64) -> Double { min(30, 5 + Double(bytes) / 20_000_000) }

    /// What every connection gets before anything is read: SQL in the file may not call functions that reach outside it, nothing is written,
    /// no other file is attached, and no statement runs for ever.
    static func guardConnection(_ db: OpaquePointer, seconds: Double) -> StatementLimit {
        sqlite3_exec(db, "PRAGMA trusted_schema = OFF; PRAGMA query_only = ON;", nil, nil, nil)
        sqlite3_limit(db, SQLITE_LIMIT_ATTACHED, 0)
        return StatementLimit(db, seconds: seconds)
    }

    /// The tables of the file that are safe to read: ordinary ones, and the two search tables a build makes, as a build makes them (`search`).
    /// `isPlain` is false when the file holds anything else that runs SQL of its own: a view, a trigger, another virtual table, which can point
    /// at a view that never ends, or a table with a column that is worked out at every read, where one value can take as long as the file likes
    /// in a single step that the statement limit cannot stop. SQLite itself stores the SQL of an ordinary table as `CREATE TABLE …` and refuses
    /// a file whose types and names disagree with it.
    private static func readSchema(_ db: OpaquePointer) throws -> (tables: [String], search: Set<String>, isPlain: Bool) {
        var stmt: OpaquePointer?
        let sql = """
        SELECT type, name, sql, name LIKE 'sqlite_%',
               CASE WHEN sql LIKE 'CREATE TABLE%' THEN EXISTS (SELECT 1 FROM pragma_table_xinfo(sqlite_master.name) WHERE hidden IN (2, 3)) END
        FROM sqlite_master ORDER BY name;
        """
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw LocalGraphV2Error.queryFailed(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(stmt) }
        func text(_ index: Int32) -> String { sqlite3_column_text(stmt, index).map { String(cString: $0) } ?? "" }
        var ordinary: Set<String> = [], search: Set<String> = [], visible: [String] = [], isPlain = true
        var code = sqlite3_step(stmt)
        while code == SQLITE_ROW {
            let type = text(0).lowercased(), name = text(1), sql = text(2)
            if type == "table", sql.prefix(12).uppercased() == "CREATE TABLE", sqlite3_column_int(stmt, 4) == 0 {
                ordinary.insert(name)
            } else if type == "table", isBuiltSearchTable(name, sql: sql) {
                search.insert(name)
            } else if type != "index" {
                isPlain = false
            }
            if sqlite3_column_int(stmt, 3) == 0 { visible.append(name) }
            code = sqlite3_step(stmt)
        }
        guard code == SQLITE_DONE else { throw rowScanError(code: code, extendedCode: sqlite3_extended_errcode(db)) }
        // A search table reads these five, so they have to be tables too.
        let whole = search.filter { name in ["data", "idx", "content", "docsize", "config"].allSatisfy { ordinary.contains("\(name)_\($0)") } }
        return (visible.filter { ordinary.contains($0) || whole.contains($0) }, whole, isPlain && whole == search)
    }

    private static let searchTables: Set<String> = ["entity_search", "episode_search"]

    /// Only named columns and a tokenizer: any other option, `content` above all, makes the table read something else.
    private static func isBuiltSearchTable(_ name: String, sql: String) -> Bool {
        guard searchTables.contains(name) else { return false }
        let item = #"([a-z_][a-z0-9_]*(\s+UNINDEXED)?|tokenize\s*=\s*'[^']*')"#
        let pattern = #"^CREATE VIRTUAL TABLE ["'`\[]?"# + name + #"["'`\]]?\s+USING\s+fts5\s*\(\s*"# + item + #"(\s*,\s*"# + item + #")*\s*\)$"#
        return sql.range(of: pattern, options: [.regularExpression, .caseInsensitive]) != nil
    }

    /// Validates a staged `graph.db` file strictly via an immutable read-only SQLite open (never creating
    /// `-wal`/`-shm` sidecars or mutating the file), a schema that holds only what a build makes, `PRAGMA quick_check(1)`,
    /// Schema v2 compatibility, and the reads of a launch.
    public static func validateCompatibility(at fileURL: URL) throws {
        try validateCompatibility(at: fileURL, statementSeconds: statementSeconds(bytes: FileIdentity(fileURL)?.size ?? 0))
    }

    static func validateCompatibility(at fileURL: URL, statementSeconds: Double) throws {
        let fh = try FileHandle(forReadingFrom: fileURL)
        let header = fh.readData(ofLength: 16)
        try? fh.close()
        let sqliteMagic = Data("SQLite format 3\0".utf8)
        guard header == sqliteMagic else {
            throw LocalGraphV2Error.invalidSQLiteHeader
        }
        let allowed = CharacterSet(charactersIn: "?#%").inverted
        let encoded = fileURL.path.addingPercentEncoding(withAllowedCharacters: allowed) ?? fileURL.path
        let uri = "file:\(encoded)?mode=ro&immutable=1"
        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_READONLY | SQLITE_OPEN_URI | SQLITE_OPEN_NOMUTEX
        let rc = sqlite3_open_v2(uri, &handle, flags, nil)
        guard rc == SQLITE_OK, let opened = handle else {
            let msg = handle.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "rc=\(rc)"
            if let handle { sqlite3_close(handle) }
            throw LocalGraphV2Error.openFailed(msg)
        }
        let reader = LocalGraphV2Reader(opened, at: fileURL, statementSeconds: statementSeconds)
        defer { reader.close() }

        // 1. Nothing in the file runs SQL of its own. This comes first: the integrity check below already reads search tables and columns.
        guard let schema = try? readSchema(opened) else {
            throw LocalGraphV2Error.integrityCheckFailed("unreadable schema")
        }
        guard schema.isPlain else {
            throw LocalGraphV2Error.integrityCheckFailed("a view, trigger, virtual table or generated column that no build makes")
        }

        // 2. Structural integrity check.
        var qcStmt: OpaquePointer?
        guard sqlite3_prepare_v2(opened, "PRAGMA quick_check(1);", -1, &qcStmt, nil) == SQLITE_OK,
              let qc = qcStmt else {
            throw LocalGraphV2Error.integrityCheckFailed("quick_check prepare failed")
        }
        defer { sqlite3_finalize(qc) }
        guard sqlite3_step(qc) == SQLITE_ROW,
              let cStr = sqlite3_column_text(qc, 0),
              String(cString: cStr).lowercased() == "ok" else {
            throw LocalGraphV2Error.integrityCheckFailed("quick_check did not return ok")
        }
        sqlite3_reset(qc)  // It is done: its time must not count toward the statements below.

        // 3. Check user tables exist and verify schema major version == 2 when `schema_meta` is present.
        guard !schema.tables.isEmpty else {
            throw LocalGraphV2Error.missingRequiredTables(["entities"])
        }
        if schema.tables.contains("schema_meta") {
            var verStmt: OpaquePointer?
            if sqlite3_prepare_v2(opened, "SELECT value FROM schema_meta WHERE key = 'schema_version' LIMIT 1;", -1, &verStmt, nil) == SQLITE_OK,
               let vs = verStmt {
                defer { sqlite3_finalize(vs) }
                if sqlite3_step(vs) == SQLITE_ROW, let c = sqlite3_column_text(vs, 0) {
                    let raw = String(cString: c).trimmingCharacters(in: .whitespacesAndNewlines)
                    let major = raw.split(separator: ".").first.flatMap { Int($0) }
                    if let major, major != 2 {
                        throw LocalGraphV2Error.unsupportedSchemaVersion(raw)
                    }
                }
            }
        }

        // 4. What the app reads at every launch before it shows anything. Ordinary tables can be made so that this takes hours (one ID repeated
        // in tables that are joined), and an installed graph would do it again each time. All of it gets the time of one statement, so a
        // read that was stopped is over it too.
        let start = clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID)
        try reader.readAsAtLaunch()
        let seconds = Double(clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID) - start) / 1_000_000_000
        guard seconds <= statementSeconds else {
            throw LocalGraphV2Error.integrityCheckFailed("reading it takes too long")
        }
    }

    /// The reads made when a graph is loaded, which the main thread waits for: a read added to that load belongs here too. As
    /// there, only the summary has to work; a table that lacks a column is read as empty.
    private func readAsAtLaunch() throws {
        _ = try inspectSummary()
        _ = try? loadHiddenPeople()
        _ = loadPeopleSummaries(limit: 500)
        _ = loadEvents(limit: 500)
        _ = loadPlaces(limit: 500)
        _ = try? loadHiddenPeople()  // Once more, for the places.
        _ = try? loadPlaceResidents()
        _ = try? loadResidentPeople()
        _ = try? loadGraphNodeIDs()
    }

    private struct FileIdentity: Equatable {
        let device: UInt64
        let inode: UInt64
        let size: UInt64
        let modified: Date

        init?(_ url: URL) {
            guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.resolvingSymlinksInPath().path),
                  let device = attrs[.systemNumber] as? NSNumber, let inode = attrs[.systemFileNumber] as? NSNumber,
                  let size = attrs[.size] as? NSNumber, let modified = attrs[.modificationDate] as? Date else { return nil }
            self.device = device.uint64Value
            self.inode = inode.uint64Value
            self.size = size.uint64Value
            self.modified = modified
        }
    }

    /// Opens a decrypted `graph.db` from a local file path in strictly read-only mode.
    public convenience init(fileURL: URL) throws {
        try self.init(fileURL: fileURL, statementSeconds: Self.statementSeconds(bytes: FileIdentity(fileURL)?.size ?? 0))
    }

    /// Takes over a connection that `validateCompatibility` opened.
    private init(_ opened: OpaquePointer, at fileURL: URL, statementSeconds: Double) {
        temporaryURL = nil
        sourceURL = fileURL
        sourceIdentity = FileIdentity(fileURL)
        db = opened
        statementLimit = Self.guardConnection(opened, seconds: statementSeconds)
        dataVersion = Self.readDataVersion(opened)
    }

    init(fileURL: URL, statementSeconds: Double) throws {
        self.temporaryURL = nil
        self.sourceURL = fileURL
        self.sourceIdentity = FileIdentity(fileURL)
        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX
        let rc = sqlite3_open_v2(fileURL.path, &handle, flags, nil)
        guard rc == SQLITE_OK, let opened = handle else {
            let msg = handle.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "rc=\(rc)"
            if let handle { sqlite3_close(handle) }
            throw LocalGraphV2Error.openFailed(msg)
        }
        self.db = opened
        self.statementLimit = Self.guardConnection(opened, seconds: statementSeconds)
        self.dataVersion = Self.readDataVersion(opened)
    }

    /// Opens a decrypted `graph.db` byte buffer by writing it to a `0600` temporary file
    /// that is unlinked upon `deinit`.
    public init(decryptedBytes: Data) throws {
        let sqliteMagic = Data("SQLite format 3\0".utf8)
        guard decryptedBytes.count >= 16, decryptedBytes.prefix(16) == sqliteMagic else {
            throw LocalGraphV2Error.invalidSQLiteHeader
        }
        let tempDir = FileManager.default.temporaryDirectory
        let tempFile = tempDir.appendingPathComponent("threadline-graph-v2-\(UUID().uuidString).db")
        let created = FileManager.default.createFile(
            atPath: tempFile.path,
            contents: decryptedBytes,
            attributes: [.posixPermissions: 0o600]
        )
        guard created else {
            throw LocalGraphV2Error.openFailed("unable to create 0600 temp file")
        }
        self.temporaryURL = tempFile
        self.sourceURL = tempFile
        self.sourceIdentity = FileIdentity(tempFile)

        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX
        let rc = sqlite3_open_v2(tempFile.path, &handle, flags, nil)
        guard rc == SQLITE_OK, let opened = handle else {
            let msg = handle.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "rc=\(rc)"
            if let handle { sqlite3_close(handle) }
            try? FileManager.default.removeItem(at: tempFile)
            throw LocalGraphV2Error.openFailed(msg)
        }
        self.db = opened
        self.statementLimit = Self.guardConnection(opened, seconds: Self.statementSeconds(bytes: UInt64(decryptedBytes.count)))
        self.dataVersion = Self.readDataVersion(opened)
    }

    private static func readDataVersion(_ db: OpaquePointer) -> Int32? {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, "PRAGMA data_version;", -1, &statement, nil) == SQLITE_OK else { return nil }
        defer { sqlite3_finalize(statement) }
        guard sqlite3_step(statement) == SQLITE_ROW else { return nil }
        return sqlite3_column_int(statement, 0)
    }

    /// Deep reads stay on the original connection. A replaced, modified or missing path requires a new load.
    public func checkSourceIdentity() throws {
        try Task.checkCancellation()
        guard let db, let sourceIdentity, FileIdentity(sourceURL) == sourceIdentity,
              let dataVersion, Self.readDataVersion(db) == dataVersion else { throw LocalGraphV2Error.sourceChanged }
        var moved: Int32 = 0
        guard sqlite3_file_control(db, "main", SQLITE_FCNTL_HAS_MOVED, &moved) == SQLITE_OK, moved == 0 else {
            throw LocalGraphV2Error.sourceChanged
        }
    }

    deinit {
        close()
        if let temporaryURL {
            try? FileManager.default.removeItem(at: temporaryURL)
        }
    }

    /// Lists the user tables of `graph.db` that are safe to read (`readSchema`).
    public func tableNames() throws -> [String] {
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        return try Self.readSchema(db).tables
    }

    private static let retiredTables: Set<String> = [
        "episodes", "episode_participants", "episode_places", "episode_search",
        "episode_search_data", "episode_search_idx", "episode_search_content", "episode_search_docsize", "episode_search_config",
    ]

    private func hasLegacyEpisodeRows(in tables: Set<String>) -> Bool {
        guard let db else { return false }
        for table in ["episodes", "episode_participants", "episode_places", "episode_search"] where tables.contains(table) {
            var statement: OpaquePointer?
            guard sqlite3_prepare_v2(db, "SELECT 1 FROM \(table) LIMIT 1", -1, &statement, nil) == SQLITE_OK else {
                return true
            }
            let result = sqlite3_step(statement)
            sqlite3_finalize(statement)
            if result != SQLITE_DONE { return true }
        }
        return false
    }

    /// Drops an outdated "last contact" field from the heading of an older compact card.
    private static func compactCardWithoutLegacyContact(_ markdown: String) -> String {
        let end = markdown.firstIndex(of: "\n") ?? markdown.endIndex
        let heading = markdown[..<end]
        guard heading.hasPrefix("**"), heading.hasSuffix(")"),
              let metadata = heading.range(of: "** ("), metadata.lowerBound != heading.startIndex else { return markdown }
        let fields = heading[metadata.upperBound..<heading.index(before: end)].components(separatedBy: " · ")
        guard fields.last?.hasPrefix("last contact ") == true else { return markdown }

        let remaining = fields.dropLast().joined(separator: " · ")
        let titleEnd = heading.index(metadata.upperBound, offsetBy: -2)
        let title = heading[..<titleEnd]
        return String(title) + (remaining.isEmpty ? "" : " (\(remaining))") + markdown[end...]
    }

    /// Verifies required Schema v2 tables and reports counts for visible tables.
    public func inspectSummary(requiredTables: [String] = []) throws -> LocalGraphV2Summary {
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        let schema = try Self.readSchema(db), existingSet = Set(schema.tables)
        let visible = existingSet.subtracting(Self.retiredTables).sorted()
        let missing = requiredTables.filter { !existingSet.contains($0) }
        if !missing.isEmpty {
            throw LocalGraphV2Error.missingRequiredTables(missing)
        }
        var counts: [String: Int64] = [:]
        for table in visible {
            // The rows of a search table are those of its own content table, which SQLite counts without running the search module.
            counts[table] = try rowCount(forValidatedTable: schema.search.contains(table) ? table + "_content" : table)
        }
        let version = try? readSchemaVersionIfPresent(existingTables: existingSet)
        return LocalGraphV2Summary(tables: visible, schemaVersion: version, rowCounts: counts)
    }

    private let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

    /// Reads up to `limit` rows from a validated user table in read-only mode.
    public func previewRows(table: String, limit: Int = 50) throws -> [LocalGraphV2Row] {
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        let existing = try tableNames()
        guard existing.contains(table), !Self.retiredTables.contains(table) else {
            throw LocalGraphV2Error.missingRequiredTables([table])
        }
        let clampedLimit = max(1, min(limit, 500))
        let escaped = table.replacingOccurrences(of: "\"", with: "\"\"")
        let hiddenColumns: Set<String>
        switch table {
        case "person_peer_affinity":
            hiddenColumns = ["shared_events_json"]
        case "person_cards" where hasLegacyEpisodeRows(in: Set(existing)):
            hiddenColumns = ["compact_card_md"]
        case "entity_metrics" where hasLegacyEpisodeRows(in: Set(existing)):
            hiddenColumns = [
                "last_shared_event_date", "last_direct_ym", "shared_event_count", "closeness_score",
                "dormant_months", "reconnect_score", "trip_closeness_score",
            ]
        default:
            hiddenColumns = []
        }
        let columnsSQL: String
        if !hiddenColumns.isEmpty {
            columnsSQL = columnNames(ofKnownTable: table).subtracting(hiddenColumns).sorted().map { column in
                if table == "person_peer_affinity", column == "top_reason" {
                    return "CASE WHEN top_reason LIKE 'episode:%' THEN NULL ELSE top_reason END AS top_reason"
                }
                return "\"\(column.replacingOccurrences(of: "\"", with: "\"\""))\""
            }.joined(separator: ", ")
            if columnsSQL.isEmpty { return [] }
        } else {
            columnsSQL = "*"
        }
        let sql = "SELECT \(columnsSQL) FROM \"\(escaped)\" LIMIT ?1;"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw LocalGraphV2Error.queryFailed(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_int(stmt, 1, Int32(clampedLimit))
        let colCount = Int(sqlite3_column_count(stmt))
        var columns: [String] = []
        columns.reserveCapacity(colCount)
        for i in 0..<colCount {
            let name = sqlite3_column_name(stmt, Int32(i)).map { String(cString: $0) } ?? "col_\(i)"
            columns.append(name)
        }
        var rows: [LocalGraphV2Row] = []
        var rowIndex = 0
        while try readNextRow(stmt, cancellable: false) {
            var values: [String: String] = [:]
            for i in 0..<colCount {
                let colType = sqlite3_column_type(stmt, Int32(i))
                let text: String
                switch colType {
                case SQLITE_NULL:
                    text = "NULL"
                case SQLITE_INTEGER:
                    text = String(sqlite3_column_int64(stmt, Int32(i)))
                case SQLITE_FLOAT:
                    text = String(sqlite3_column_double(stmt, Int32(i)))
                case SQLITE_BLOB:
                    let n = sqlite3_column_bytes(stmt, Int32(i))
                    text = "<blob \(n) bytes>"
                default:
                    text = sqlite3_column_text(stmt, Int32(i)).map { String(cString: $0) } ?? ""
                }
                values[columns[i]] = text
            }
            rows.append(LocalGraphV2Row(id: rowIndex, columns: columns, values: values))
            rowIndex += 1
        }
        return rows
    }

    // MARK: - Rich Typed Schema v2 Queries

    /// Loads people summaries joined across `entities`, `entity_metrics`, `entity_bios`,
    /// `person_cards`, and `edges_with_status`. Gracefully returns `[]` if `entities` is
    /// missing/empty or degrades cleanly when optional Schema v2 tables are absent.
    public func loadPeopleSummaries(limit: Int = 200) -> [LocalGraphPerson] {
        (try? readPeople(limit: max(1, min(limit, 2_000)))) ?? []
    }

    /// Every person in compact form, with large presentation-only fields omitted.
    public func loadAskPeople() throws -> [LocalGraphPerson] {
        try readPeople(compact: true)
    }

    public func loadPerson(id: String) throws -> LocalGraphPerson? {
        try readPeople(id: id).first
    }

    /// Everyone, each exactly as `loadPerson` gives them, highest ranked first: what the Profiles page draws its cards from.
    package func loadAllPeople() throws -> [LocalGraphPerson] {
        try readPeople()
    }

    private func readPeople(limit: Int? = nil, id: String? = nil, compact: Bool = false, residentsOnly: Bool = false) throws -> [LocalGraphPerson] {
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        let tables = try Set(tableNames())
        guard tables.contains("entities") else { return [] }
        guard !residentsOnly || tables.contains("person_places") else { return [] }
        let entCols = columnNames(ofKnownTable: "entities")

        let nameExpr: String
        if entCols.contains("preferred_name") {
            nameExpr = "COALESCE(NULLIF(e.preferred_name, ''), e.id)"
        } else if entCols.contains("name") {
            nameExpr = "COALESCE(NULLIF(e.name, ''), e.id)"
        } else {
            nameExpr = "e.id"
        }

        let typeFilter: String
        if entCols.contains("type") {
            typeFilter = "e.type = 'PERSON'"
        } else if entCols.contains("kind") {
            typeFilter = "LOWER(e.kind) = 'person'"
        } else {
            typeFilter = "1 = 1"
        }

        let idKindExpr = entCols.contains("identity_kind") ? "COALESCE(e.identity_kind, 'local')" : "'local'"
        let isGlobExpr = entCols.contains("is_global") ? "COALESCE(e.is_global, 1)" : "1"
        let noteExpr = entCols.contains("note") ? "e.note" : "NULL"
        let tierExpr = entCols.contains("tier") ? "e.tier" : "NULL"

        let hasMetrics = tables.contains("entity_metrics")
        let hasBios = tables.contains("entity_bios")
        let hasCards = tables.contains("person_cards")
        let legacyEpisodeData = (hasMetrics || hasCards) && hasLegacyEpisodeRows(in: tables)

        let (relCounts, edgeMsgCounts) = compact ? ([:], [:]) : loadEdgeCountsByEntity(tables: tables, entityID: id)

        let directMonths = legacyEpisodeData && hasMetrics && columnNames(ofKnownTable: "entity_metrics").contains("active_1on1_months")
            ? "em.active_1on1_months" : "NULL"
        let score = legacyEpisodeData ? directMonths : "COALESCE(em.closeness_score, 0.0)"
        let metricsSelect = hasMetrics
            ? "COALESCE(em.pagerank, 0.0), \(score), em.friend_pr_pct, COALESCE(em.ego_seen_count, 0), em.is_global"
            : "0.0, 0.0, NULL, 0, NULL"
        let bioSelect = hasBios ? (compact ? "SUBSTR(eb.long_description, 1, 2000)" : "eb.long_description") : "NULL"
        let chaptersSelect = hasBios && !compact && columnNames(ofKnownTable: "entity_bios").contains("milestones_json") ? "eb.milestones_json" : "NULL"
        let cardSelect = hasCards
            ? """
            pc.entity_id, pc.preferred_name, pc.identity_kind, pc.is_global,
            pc.ego_rel_roles, pc.is_friend, pc.is_family, pc.family_qualifier,
            pc.is_coworker, pc.has_active_romantic, pc.has_ended_romantic_with_ego,
            pc.is_unresolved_handle, pc.current_city, pc.current_work, pc.current_school,
            \(compact ? "NULL, NULL" : "pc.current_partner, pc.current_partner_status"), pc.top_interests_json,
            \(compact ? "NULL" : "pc.active_mutuals_json"), pc.birthday_mmdd, pc.birthday_label,
            \(compact ? "NULL, SUBSTR(pc.short_bio, 1, 2000), SUBSTR(pc.lately_text, 1, 2000)" : "pc.allergies_json, pc.short_bio, pc.lately_text"), pc.lately_as_of_ym,
            \(compact ? "NULL, pc.facets_json" : "pc.compact_card_md, pc.facets_json")
            """
            : """
            NULL, NULL, NULL, NULL,
            NULL, 0, 0, NULL,
            0, 0, 0,
            0, NULL, NULL, NULL,
            NULL, NULL, NULL,
            NULL, NULL, NULL,
            NULL, NULL, NULL, NULL,
            NULL, NULL
            """

        var joins = ""
        if hasMetrics {
            joins += " LEFT JOIN entity_metrics em ON em.entity_id = e.id"
        }
        if hasBios {
            joins += " LEFT JOIN entity_bios eb ON eb.entity_id = e.id"
        }
        if hasCards {
            joins += " LEFT JOIN person_cards pc ON pc.entity_id = e.id"
        }

        let orderExpr = hasMetrics
            ? "COALESCE(em.pagerank, 0.0) DESC, \(nameExpr) ASC"
            : "\(nameExpr) ASC"

        let matchID = id == nil ? "" : "AND e.id = ?1"
        let roles = Self.currentResidenceRoles.map { "'\($0)'" }.joined(separator: ", ")
        let matchResidents = residentsOnly ? "AND e.id IN (SELECT person_id FROM person_places WHERE role IN (\(roles)))" : ""
        let sqlLimit = limit == nil ? "" : "LIMIT ?1"
        let sql = """
        SELECT
            e.id,
            \(nameExpr),
            \(idKindExpr),
            \(isGlobExpr),
            \(noteExpr),
            \(tierExpr),
            \(metricsSelect),
            \(bioSelect),
            \(cardSelect),
            \(chaptersSelect)
        FROM entities e
        \(joins)
        WHERE \(typeFilter) \(matchID) \(matchResidents)
        ORDER BY \(orderExpr) \(sqlLimit);
        """

        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw LocalGraphV2Error.queryFailed("people")
        }
        defer { sqlite3_finalize(stmt) }
        if let id { bindText(stmt, 1, id) }
        if let limit { sqlite3_bind_int(stmt, 1, Int32(limit)) }

        var people: [LocalGraphPerson] = []
        // A file without primary keys can repeat a person. The first row counts, so that callers can look people up by ID.
        var seen: Set<String> = []
        while try readNextRow(stmt, cancellable: compact || id != nil) {
            guard let id = columnText(stmt, 0), !id.isEmpty, seen.insert(id).inserted else { continue }
            let entityName = columnText(stmt, 1) ?? id
            let entityIdentityKind = columnText(stmt, 2) ?? "local"
            let entityIsGlobal = (columnInt(stmt, 3) ?? 1) != 0
            let entityNote = columnText(stmt, 4)
            let explicitTier = columnText(stmt, 5)

            let pagerank = columnDouble(stmt, 6) ?? 0.0
            let friendPRPct = columnInt(stmt, 8)
            let closeness: Double
            if legacyEpisodeData {
                // Two independent score terms.
                let months = Double(max(0, columnInt(stmt, 7) ?? 0))
                let friendPercentile = Double(min(100, max(0, friendPRPct ?? 0))) / 100
                closeness = ((0.45 * log1p(months) + 0.35 * friendPercentile) * 10_000).rounded(.toNearestOrEven) / 10_000
            } else {
                closeness = columnDouble(stmt, 7) ?? 0
            }
            let egoSeenCount = columnCount(stmt, 9)
            let metricsIsGlobal = columnInt(stmt, 10).map { $0 != 0 }

            let longBio = columnText(stmt, 11)

            var card: LocalGraphPersonCard?
            if let cardEntityID = columnText(stmt, 12), !cardEntityID.isEmpty {
                let markdown = columnText(stmt, 37) ?? ""
                card = LocalGraphPersonCard(
                    egoRelRoles: columnText(stmt, 16) ?? "",
                    isFriend: (columnInt(stmt, 17) ?? 0) != 0,
                    isFamily: (columnInt(stmt, 18) ?? 0) != 0,
                    familyQualifier: columnText(stmt, 19),
                    isCoworker: (columnInt(stmt, 20) ?? 0) != 0,
                    hasActiveRomantic: (columnInt(stmt, 21) ?? 0) != 0,
                    hasEndedRomanticWithEgo: (columnInt(stmt, 22) ?? 0) != 0,
                    isUnresolvedHandle: (columnInt(stmt, 23) ?? 0) != 0,
                    currentCity: columnText(stmt, 24),
                    currentWork: columnText(stmt, 25),
                    currentSchool: columnText(stmt, 26),
                    currentPartner: columnText(stmt, 27),
                    currentPartnerStatus: columnText(stmt, 28),
                    topInterests: parseStringArrayJSON(columnText(stmt, 29)),
                    activeMutuals: parseStringArrayJSON(columnText(stmt, 30)),
                    birthdayMMDD: columnText(stmt, 31),
                    birthdayLabel: columnText(stmt, 32),
                    allergies: parseStringArrayJSON(columnText(stmt, 33)),
                    shortBio: columnText(stmt, 34),
                    latelyText: columnText(stmt, 35),
                    latelyAsOfYM: columnText(stmt, 36),
                    compactCardMarkdown: legacyEpisodeData ? Self.compactCardWithoutLegacyContact(markdown) : markdown,
                    facetsJSON: columnText(stmt, 38) ?? "[]"
                )
            }

            let cardPreferredName = columnText(stmt, 13)
            let cardIdentityKind = columnText(stmt, 14)
            let cardIsGlobal = columnInt(stmt, 15).map { $0 != 0 }

            let displayName = (cardPreferredName?.isEmpty == false ? cardPreferredName : nil) ?? entityName
            let identityKind = (cardIdentityKind?.isEmpty == false ? cardIdentityKind : nil) ?? entityIdentityKind
            let isGlobal = cardIsGlobal ?? metricsIsGlobal ?? entityIsGlobal

            let bio = [longBio, card?.shortBio, entityNote]
                .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
                .first { !$0.isEmpty }

            let tier: String?
            if let explicitTier, !explicitTier.isEmpty {
                tier = explicitTier
            } else if identityKind == "owner" {
                tier = "owner"
            } else if card?.isFamily == true {
                tier = "family"
            } else if card?.isFriend == true {
                tier = "friend"
            } else if card?.isCoworker == true {
                tier = "coworker"
            } else if !identityKind.isEmpty {
                tier = identityKind
            } else {
                tier = nil
            }

            let relCount = relCounts[id] ?? 0
            let msgCount = egoSeenCount > 0 ? egoSeenCount : (edgeMsgCounts[id] ?? 0)

            var person = LocalGraphPerson(
                id: id,
                name: displayName,
                tier: tier,
                identityKind: identityKind,
                isGlobal: isGlobal,
                pagerank: pagerank,
                closenessScore: closeness,
                friendPagerankPct: friendPRPct,
                bio: bio,
                relationshipCount: relCount,
                messageCount: msgCount,
                card: card
            )
            if !compact {
                let note = Self.splitClassicEntityNote(entityNote)
                person.story = LocalGraphStory(description: Self.firstNonEmpty([card?.shortBio, note.short]), long: Self.firstNonEmpty([longBio, note.long]),
                                               chapters: Self.parseClassicFullHistoryChapters(columnText(stmt, 39)))
            }
            people.append(person)
        }
        return people
    }

    /// Loads relationships involving `entityID` from `edges_with_status`, joined with
    /// `entities` / `entity_names` and optional `rel_summaries`.
    public func loadRelationships(forEntityID entityID: String) -> [LocalGraphEdge] {
        guard let db,
              !entityID.isEmpty,
              let tables = try? Set(tableNames()),
              tables.contains("edges_with_status") else {
            return []
        }

        let ewsCols = columnNames(ofKnownTable: "edges_with_status")
        guard ewsCols.contains("subject_entity_id"),
              ewsCols.contains("object_entity_id"),
              ewsCols.contains("predicate") else {
            return []
        }

        let subjNameExpr = ewsCols.contains("subject_name") ? "ews.subject_name" : "ews.subject_entity_id"
        let objNameExpr = ewsCols.contains("object_name") ? "ews.object_name" : "ews.object_entity_id"
        let qualExpr = ewsCols.contains("qualifier") ? "ews.qualifier" : "NULL"
        let statusExpr = ewsCols.contains("status") ? "COALESCE(ews.status, 'active')" : "'active'"
        let fromCandidates = ["ews.started_at", "ews.first_seen", "ews.event_date"]
            .filter { col in ewsCols.contains(String(col.dropFirst(4))) }
        let fromExpr = fromCandidates.isEmpty ? "NULL" : "COALESCE(\(fromCandidates.joined(separator: ", ")))"
        let toExpr = ewsCols.contains("ended_at") ? "ews.ended_at" : "NULL"
        let seenExpr = ewsCols.contains("seen_count") ? "COALESCE(ews.seen_count, 0)" : "0"

        let hasEntities = tables.contains("entities")
        let entCols = hasEntities ? columnNames(ofKnownTable: "entities") : []
        let entNameCol: String? = entCols.contains("preferred_name") ? "preferred_name" : (entCols.contains("name") ? "name" : nil)
        let hasEntityNames = tables.contains("entity_names")

        let otherJoin: String
        let otherNameSelect: String
        if hasEntities, let entNameCol {
            otherJoin = """
            LEFT JOIN entities oe ON oe.id = CASE
                WHEN ews.subject_entity_id = ?1 THEN ews.object_entity_id
                ELSE ews.subject_entity_id
            END
            """
            otherNameSelect = "oe.\(entNameCol)"
        } else {
            otherJoin = ""
            otherNameSelect = "NULL"
        }

        let sql = """
        SELECT
            ews.subject_entity_id,
            \(subjNameExpr),
            ews.object_entity_id,
            \(objNameExpr),
            ews.predicate,
            \(qualExpr),
            \(statusExpr),
            \(fromExpr),
            \(toExpr),
            \(seenExpr),
            \(otherNameSelect)
        FROM edges_with_status ews
        \(otherJoin)
        WHERE ews.subject_entity_id = ?1 OR ews.object_entity_id = ?1
        ORDER BY \(seenExpr) DESC, ews.predicate ASC, ews.subject_entity_id ASC, ews.object_entity_id ASC;
        """

        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            return []
        }
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, 1, entityID)

        let summaryByOther = loadRelationshipSummaries(forEntityID: entityID, tables: tables)
        let aliasByEntity = hasEntityNames ? loadFirstEntityNames() : [:]

        var edges: [LocalGraphEdge] = []
        var idx = 0
        while sqlite3_step(stmt) == SQLITE_ROW {
            guard let subjID = columnText(stmt, 0),
                  let objID = columnText(stmt, 2),
                  let predicate = columnText(stmt, 4) else {
                continue
            }
            let subjName = columnText(stmt, 1)
            let objName = columnText(stmt, 3)
            let qualifier = columnText(stmt, 5)
            let status = columnText(stmt, 6) ?? "active"
            let fromDate = columnText(stmt, 7)
            let toDate = columnText(stmt, 8)
            let seenCount = columnCount(stmt, 9)
            let joinedOtherName = columnText(stmt, 10)

            let isOutgoing = (subjID == entityID)
            let otherID = isOutgoing ? objID : subjID
            let edgeFallbackName = isOutgoing ? objName : subjName
            let otherName = [joinedOtherName, edgeFallbackName, aliasByEntity[otherID]]
                .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
                .first { !$0.isEmpty } ?? otherID

            let edgeID = "\(subjID)|\(predicate)|\(qualifier ?? "")|\(objID)|\(status)|\(idx)"
            idx += 1

            edges.append(LocalGraphEdge(
                id: edgeID,
                otherID: otherID,
                otherName: otherName,
                predicate: predicate,
                qualifier: qualifier,
                direction: isOutgoing ? "outgoing" : "incoming",
                status: status,
                fromDate: fromDate,
                toDate: toDate,
                seenCount: seenCount,
                summary: summaryByOther[otherID]
            ))
        }
        return edges
    }

    /// For every entity, the ids at the other ends of its edges, in the order `loadRelationships` lists them: that order for everyone at once,
    /// in one read.
    package func loadLinkedIDs() throws -> [String: [String]] {
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        guard try tableNames().contains("edges_with_status") else { return [:] }
        let columns = columnNames(ofKnownTable: "edges_with_status")
        guard columns.isSuperset(of: ["subject_entity_id", "object_entity_id", "predicate"]) else { return [:] }
        let seen = columns.contains("seen_count") ? "COALESCE(seen_count, 0)" : "0"
        let sql = """
        SELECT subject_entity_id, object_entity_id FROM edges_with_status
        ORDER BY \(seen) DESC, predicate ASC, subject_entity_id ASC, object_entity_id ASC;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { throw LocalGraphV2Error.queryFailed("linked ids") }
        defer { sqlite3_finalize(stmt) }
        var linked: [String: [String]] = [:]
        while try readNextRow(stmt, cancellable: true) {
            guard let subject = columnText(stmt, 0), let object = columnText(stmt, 1) else { continue }
            linked[subject, default: []].append(object)
            if object != subject { linked[object, default: []].append(subject) }
        }
        return linked
    }

    /// Where everyone studied, as `loadRelationships` gives those edges for one person, in the same order and in one read.
    package func loadStudies() throws -> [String: [LocalGraphEdge]] {
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        let tables = Set(try tableNames())
        guard tables.contains("edges_with_status") else { return [:] }
        let columns = columnNames(ofKnownTable: "edges_with_status")
        guard columns.isSuperset(of: ["subject_entity_id", "object_entity_id", "predicate"]) else { return [:] }
        func column(_ name: String, else other: String = "NULL") -> String { columns.contains(name) ? "ews.\(name)" : other }
        let from = ["started_at", "first_seen", "event_date"].filter(columns.contains).map { "ews.\($0)" }
        let entityColumns = tables.contains("entities") ? columnNames(ofKnownTable: "entities") : []
        let name = ["preferred_name", "name"].first(where: entityColumns.contains)
        let sql = """
        SELECT ews.subject_entity_id, ews.object_entity_id, COALESCE(NULLIF(TRIM(\(name.map { "school.\($0)" } ?? "NULL")), ''), \(column("object_name", else: "ews.object_entity_id"))),
               COALESCE(\(column("status")), 'active'), \(from.isEmpty ? "NULL" : "COALESCE(\(from.joined(separator: ", ")), NULL)"), \(column("ended_at")),
               COALESCE(\(column("seen_count")), 0) AS seen
        FROM edges_with_status ews \(name == nil ? "" : "LEFT JOIN entities school ON school.id = ews.object_entity_id")
        WHERE ews.predicate = 'studied_at'
        ORDER BY seen DESC, ews.subject_entity_id ASC, ews.object_entity_id ASC;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { throw LocalGraphV2Error.queryFailed("studies") }
        defer { sqlite3_finalize(stmt) }
        var studies: [String: [LocalGraphEdge]] = [:]
        while try readNextRow(stmt, cancellable: true) {
            guard let person = columnText(stmt, 0), let school = columnText(stmt, 1), let name = columnText(stmt, 2) else { continue }
            studies[person, default: []].append(LocalGraphEdge(
                id: "\(person)|studied_at|\(school)|\(studies[person]?.count ?? 0)", otherID: school, otherName: name.trimmingCharacters(in: .whitespacesAndNewlines),
                predicate: "studied_at", qualifier: nil, direction: "outgoing", status: columnText(stmt, 3) ?? "active",
                fromDate: columnText(stmt, 4), toDate: columnText(stmt, 5), seenCount: columnCount(stmt, 6), summary: nil
            ))
        }
        return studies
    }

    /// Which of `ids` know each other now, each pair once: a direct edge between the two whose status is `active`. Ended, planned and
    /// unverified edges are left out, and so are links that go through somebody or something else.
    package func loadCurrentPairs(among ids: [String]) throws -> [(String, String)] {
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        guard ids.count > 1, try tableNames().contains("edges_with_status"),
              columnNames(ofKnownTable: "edges_with_status").isSuperset(of: ["subject_entity_id", "object_entity_id", "status"]) else { return [] }
        let places = (1...ids.count).map { "?\($0)" }.joined(separator: ",")
        let sql = """
        SELECT DISTINCT MIN(subject_entity_id, object_entity_id), MAX(subject_entity_id, object_entity_id) FROM edges_with_status
        WHERE subject_entity_id IN (\(places)) AND object_entity_id IN (\(places)) AND subject_entity_id <> object_entity_id AND status = 'active'
        ORDER BY 1, 2;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { throw LocalGraphV2Error.queryFailed("current pairs") }
        defer { sqlite3_finalize(stmt) }
        for (place, id) in ids.enumerated() { bindText(stmt, Int32(place + 1), id) }
        var pairs: [(String, String)] = []
        while try readNextRow(stmt, cancellable: true) {
            if let one = columnText(stmt, 0), let other = columnText(stmt, 1) { pairs.append((one, other)) }
        }
        return pairs
    }

    /// The people the graph pages have no node for (`classicHiddenStatuses`), the names that are theirs alone, and which of them are former
    /// partners of the owner. A name is any the graph writes them under (`entity_names`), but never one that somebody who is shown also has.
    /// The owner is never one of them.
    package func loadHiddenPeople() throws -> (ids: Set<String>, names: Set<String>, formerPartners: Set<String>) {
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        let tables = try Set(tableNames()), columns = tables.contains("entities") ? columnNames(ofKnownTable: "entities") : []
        guard columns.isSuperset(of: ["id", "status"]) else { return ([], [], []) }
        func rows(_ sql: String, _ read: (OpaquePointer?) -> Bool) throws {
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { throw LocalGraphV2Error.queryFailed("hidden people") }
            defer { sqlite3_finalize(stmt) }
            while try readNextRow(stmt, cancellable: true) { if !read(stmt) { break } }
        }
        let hidden = Self.classicHiddenStatuses.map { "'\($0)'" }.joined(separator: ", ")
        let owner = columns.contains("identity_kind") ? "(COALESCE(e.identity_kind, '') = 'owner' OR e.id = 'owner')" : "e.id = 'owner'"
        let person = columns.contains("type") ? "e.type = 'PERSON'" : "1 = 1"
        let name = columns.contains("preferred_name") ? "e.preferred_name" : columns.contains("name") ? "e.name" : "NULL"
        let cards = tables.contains("person_cards") ? columnNames(ofKnownTable: "person_cards") : []
        let ended = cards.contains("has_ended_romantic_with_ego") ? "COALESCE(pc.has_ended_romantic_with_ego, 0)" : "0"

        var ids = Set<String>(), names = Set<String>(), formerPartners = Set<String>(), owners = Set<String>(), shownNames = Set<String>()
        try rows("""
        SELECT e.id, \(name), \(cards.contains("preferred_name") ? "pc.preferred_name" : "NULL"),
            CASE WHEN LOWER(COALESCE(e.status, 'named')) IN (\(hidden)) AND NOT \(owner) THEN 1 ELSE 0 END, \(ended), \(owner)
        FROM entities e \(cards.isEmpty ? "" : "LEFT JOIN person_cards pc ON pc.entity_id = e.id") WHERE \(person) ORDER BY 4 DESC;
        """) { stmt in
            guard let id = columnText(stmt, 0) else { return true }
            let own = [columnText(stmt, 1), columnText(stmt, 2)].compactMap { $0.map(Self.nameKey) }
            if columnInt(stmt, 3) == 1 {
                ids.insert(id)
                names.formUnion(own)
                if columnInt(stmt, 4) == 1 { formerPartners.insert(id) }
            } else if ids.isEmpty {
                return false
            } else {
                shownNames.formUnion(own)
                if columnInt(stmt, 5) == 1 { owners.insert(id) }
            }
            return true
        }
        guard !ids.isEmpty else { return ([], [], []) }
        if tables.contains("entity_names"), columnNames(ofKnownTable: "entity_names").isSuperset(of: ["entity_id", "name"]) {
            try rows("SELECT n.entity_id, n.name FROM entity_names n JOIN entities e ON e.id = n.entity_id WHERE \(person);") { stmt in
                guard let id = columnText(stmt, 0), let key = columnText(stmt, 1).map(Self.nameKey) else { return true }
                if ids.contains(id) { names.insert(key) } else { shownNames.insert(key) }
                return true
            }
        }
        // Somebody who is left out may have no card to say so; the tie itself does. One that goes on now is not a former one.
        if tables.contains("edges_with_status"),
           columnNames(ofKnownTable: "edges_with_status").isSuperset(of: ["subject_entity_id", "object_entity_id", "predicate", "status"]) {
            var now = Set<String>(), before = Set<String>()
            try rows("SELECT subject_entity_id, object_entity_id, status FROM edges_with_status WHERE predicate = 'romantic' AND status IN ('active', 'ended');") { stmt in
                guard let one = columnText(stmt, 0), let other = columnText(stmt, 1) else { return true }
                for (id, partner) in [(one, other), (other, one)] where ids.contains(id) && owners.contains(partner) {
                    if columnText(stmt, 2) == "ended" { before.insert(id) } else { now.insert(id) }
                }
                return true
            }
            formerPartners.formUnion(before.subtracting(now))
        }
        names.subtract(shownNames)
        names.remove("")
        return (ids, names, formerPartners)
    }

    /// Who is or was a romantic partner of the owner, the people the graph pages leave out too, and the names of the owner's family.
    ///
    /// A card says so (`has_ended_romantic_with_ego`, and `has_active_romantic`, which Schema v2 sets for the owner's own partners alone), or a
    /// tie with the owner does: a romantic one, or a family one that is a marriage. What the graph itself doubts is given too, as not
    /// certain: a tie that is neither active nor ended, and a romantic tie to somebody whose card says family and nothing romantic.
    ///
    /// Throws when the graph has no place for either: "nobody" would then be a guess.
    package func loadOwnerPartners() throws -> LocalGraphOwnerPartners {
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        let tables = try Set(tableNames())
        func columns(_ table: String) -> Set<String> { tables.contains(table) ? columnNames(ofKnownTable: table) : [] }
        func rows(_ sql: String, _ read: (OpaquePointer?) -> Void) throws {
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { throw LocalGraphV2Error.queryFailed("owner's partners") }
            defer { sqlite3_finalize(stmt) }
            while try readNextRow(stmt, cancellable: true) { read(stmt) }
        }
        let entities = columns("entities"), cards = columns("person_cards"), ties = columns("edges_with_status")
        let hasTies = ties.isSuperset(of: ["subject_entity_id", "object_entity_id", "predicate"])
        guard hasTies || (cards.contains("entity_id") && !cards.isDisjoint(with: ["has_ended_romantic_with_ego", "has_active_romantic"])) else {
            throw LocalGraphV2Error.queryFailed("owner's partners")
        }
        var owners: Set<String> = ["owner"], certain: [String: Bool] = [:], family = Set<String>(), romanticCards = Set<String>()
        if entities.isSuperset(of: ["id", "identity_kind"]) {
            try rows("SELECT id FROM entities WHERE identity_kind = 'owner';") { if let id = columnText($0, 0) { owners.insert(id) } }
        }
        if columns("central_compact_kg").contains("ego_entity_id") {
            try rows("SELECT ego_entity_id FROM central_compact_kg;") { if let id = columnText($0, 0) { owners.insert(id) } }
        }
        if cards.contains("entity_id") {
            func flag(_ name: String) -> String { cards.contains(name) ? "COALESCE(\(name), 0)" : "0" }
            try rows("SELECT entity_id, \(flag("has_ended_romantic_with_ego")), \(flag("has_active_romantic")), \(flag("is_family")) FROM person_cards;") {
                guard let id = columnText($0, 0) else { return }
                if columnInt($0, 1) == 1 || columnInt($0, 2) == 1 { romanticCards.insert(id) }
                if columnInt($0, 3) == 1 { family.insert(id) }
            }
            for id in romanticCards { certain[id] = true }
        }
        if hasTies {
            let qualifier = ties.contains("qualifier") ? "LOWER(COALESCE(qualifier, ''))" : "''"
            let married = "\(qualifier) IN ('spouse', 'husband', 'wife', 'partner', 'fiance', 'fiancé', 'fiancee', 'ex_spouse', 'co_parent')"
            try rows("""
            SELECT subject_entity_id, object_entity_id, \(ties.contains("status") ? "COALESCE(status, 'active')" : "'active'"), predicate = 'family_of', \(qualifier) = 'co_parent'
            FROM edges_with_status WHERE predicate LIKE '%romantic%' OR predicate IN ('dating', 'engaged_to', 'married_to') OR (predicate = 'family_of' AND \(married));
            """) {
                guard let one = columnText($0, 0), let other = columnText($0, 1), owners.contains(one) != owners.contains(other) else { return }
                let id = owners.contains(one) ? other : one, isMarriage = columnInt($0, 3) == 1
                let isKnown = ["active", "ended"].contains(columnText($0, 2) ?? "") && columnInt($0, 4) != 1
                let isDoubted = family.contains(id) && !romanticCards.contains(id) && !isMarriage
                certain[id] = certain[id] == true || (isKnown && !isDoubted)
            }
        }
        for owner in owners { certain[owner] = nil }

        var names: [String: String] = [:], others: [String: [String]] = [:]
        if let name = ["preferred_name", "name"].first(where: entities.contains), entities.contains("id") {
            try rows("SELECT id, \(name) FROM entities;") { if let id = columnText($0, 0) { names[id] = columnText($0, 1) } }
        }
        if cards.isSuperset(of: ["entity_id", "preferred_name"]) {
            try rows("SELECT entity_id, preferred_name FROM person_cards;") {
                guard let id = columnText($0, 0), let name = columnText($0, 1) else { return }
                if names[id] == nil { names[id] = name } else { others[id, default: []].append(name) }
            }
        }
        if columns("entity_names").isSuperset(of: ["entity_id", "name"]) {
            try rows("SELECT entity_id, name FROM entity_names;") {
                if let id = columnText($0, 0), let name = columnText($0, 1) { others[id, default: []].append(name) }
            }
        }
        let hidden = try loadHiddenPeople(), partners = certain.sorted { $0.key < $1.key }.map { id, isCertain in
            LocalGraphOwnerPartner(id: id, name: names[id] ?? "", otherNames: Set(others[id] ?? []).subtracting([names[id] ?? ""]).sorted(), isCertain: isCertain)
        }
        let theirs = Set(partners.map { Self.nameKey($0.name) })
        return LocalGraphOwnerPartners(
            partners: partners, family: Set(family.filter { certain[$0] == nil }.compactMap { names[$0] }),
            others: Set(names.filter { certain[$0.key] == nil && !owners.contains($0.key) && !hidden.ids.contains($0.key) && !theirs.contains(Self.nameKey($0.value)) }.values),
            hidden: hidden.names.subtracting(theirs))
    }

    /// How a name is compared: capitals and the spaces around it do not count.
    package static func nameKey(_ name: String) -> String {
        name.trimmingCharacters(in: .whitespacesAndNewlines).folding(options: .caseInsensitive, locale: nil)
    }

    public func loadEpisodes(limit: Int = 300) -> [LocalGraphEpisode] { [] }

    public func loadAskEpisodes(year: Int? = nil) throws -> [LocalGraphEpisode] { [] }

    public func loadEpisode(id: String) throws -> LocalGraphEpisode? { nil }

    package func loadEvents(limit: Int = 500) -> [LocalGraphEvent] {
        Array(((try? readEvents()) ?? []).prefix(max(1, min(limit, 2_000))))
    }

    package func loadAskEvents(year: Int? = nil) throws -> [LocalGraphEvent] {
        try readEvents(year: year)
    }

    package func loadEvent(id: String) throws -> LocalGraphEvent? {
        try readEvents(id: id).first
    }

    private struct EventFact {
        let predicate: String
        let entityID: String
        let name: String
        let date: String?
        let status: String
        let isOwner: Bool
    }

    /// Each record represents one EVENT entity. Its facts come from direct attendance and location edges.
    private func readEvents(id: String? = nil, year: Int? = nil) throws -> [LocalGraphEvent] {
        try Task.checkCancellation()
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        let tables = try Set(tableNames())
        guard tables.contains("entities") else { return [] }
        let columns = columnNames(ofKnownTable: "entities")
        guard columns.isSuperset(of: ["id", "type"]) else { return [] }
        let name: String
        if columns.contains("preferred_name") {
            name = "preferred_name"
        } else if columns.contains("name") {
            name = "name"
        } else {
            return []
        }
        let edgeColumns = tables.contains("edges_with_status") ? columnNames(ofKnownTable: "edges_with_status") : []
        let note = columns.contains("note") ? "event.note" : "NULL"
        let owner = columns.contains("identity_kind") ? "other.identity_kind = 'owner' OR other.id = 'owner'" : "other.id = 'owner'"
        let date = edgeColumns.contains("event_date") ? "edge.event_date" : "NULL"
        let status = edgeColumns.contains("status") ? "edge.status" : "NULL"
        let stale = edgeColumns.contains("is_stale_plan") ? "edge.is_stale_plan" : "0"
        let filter = id == nil ? "" : "AND id = ?1"
        let yearFilter = year == nil ? "" : "WHERE event.id IN (SELECT event_id FROM facts WHERE substr(date, 1, 4) = ?2)"
        let evidence: String
        if edgeColumns.isSuperset(of: ["subject_entity_id", "object_entity_id", "predicate"]) {
            evidence = """
                SELECT event.id, edge.predicate, other.id, other.\(name),
                       \(date), \(status), \(stale), \(owner)
                FROM events event
                JOIN edges_with_status edge ON edge.object_entity_id = event.id AND edge.predicate = 'attended'
                JOIN entities other ON other.id = edge.subject_entity_id AND other.type = 'PERSON'
                UNION ALL
                SELECT event.id, edge.predicate, other.id, other.\(name),
                       \(date), \(status), \(stale), 0
                FROM events event
                JOIN edges_with_status edge ON edge.subject_entity_id = event.id AND edge.predicate = 'event_location'
                JOIN entities other ON other.id = edge.object_entity_id AND other.type = 'PLACE'
                """
        } else {
            evidence = """
                SELECT event.id, NULL, NULL, NULL, NULL, NULL, 0, 0
                FROM events event WHERE 0
                """
        }
        let sql = """
            WITH events AS (SELECT * FROM entities WHERE type = 'EVENT' \(filter)),
                 facts(event_id, predicate, other_id, other_name, date, status, stale, is_owner) AS (\(evidence))
            SELECT event.id, event.\(name), \(note), facts.predicate, facts.other_id, facts.other_name,
                   facts.date, facts.status, facts.stale, facts.is_owner
            FROM events event
            LEFT JOIN facts ON facts.event_id = event.id
            \(yearFilter)
            ORDER BY event.id, facts.predicate, facts.other_id, facts.date
            """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw LocalGraphV2Error.queryFailed("events")
        }
        defer { sqlite3_finalize(stmt) }
        if let id { bindText(stmt, 1, id) }
        if let year { bindText(stmt, 2, String(year)) }

        var records: [LocalGraphEvent] = []
        var facts: [EventFact] = []
        var current: (id: String, title: String, note: String?)?
        while try readNextRow(stmt, cancellable: true) {
            guard let eventID = columnText(stmt, 0), let title = columnText(stmt, 1), !title.isEmpty else { continue }
            if let previous = current, previous.id != eventID {
                records.append(Self.event(id: previous.id, title: previous.title, note: previous.note, facts: facts))
                facts.removeAll(keepingCapacity: true)
            }
            current = (eventID, title, columnText(stmt, 2))
            guard let predicate = columnText(stmt, 3), let entityID = columnText(stmt, 4) else { continue }
            let name = columnText(stmt, 5) ?? ""
            let status = switch (columnText(stmt, 7), columnInt(stmt, 8)) {
            case ("active", _): "confirmed"
            case ("planned", 1): "stale_plan"
            case ("planned", _): "planned"
            default: "unknown"
            }
            facts.append(EventFact(predicate: predicate, entityID: entityID, name: name, date: Self.eventDate(columnText(stmt, 6)),
                                   status: status, isOwner: columnInt(stmt, 9) == 1))
        }
        if let current {
            records.append(Self.event(id: current.id, title: current.title, note: current.note, facts: facts))
        }
        return records.sorted { left, right in
            let first = left.date ?? ""
            let second = right.date ?? ""
            return first == second ? left.id < right.id : first > second
        }
    }

    private static func event(id: String, title: String, note: String?, facts: [EventFact]) -> LocalGraphEvent {
        let attendance = facts.filter { $0.predicate == "attended" }
        let location = facts.filter { $0.predicate == "event_location" }
        let ownerAttendance = attendance.filter(\.isOwner)
        let primaryAttendance = ownerAttendance.isEmpty ? attendance : ownerAttendance
        let statuses = Set(primaryAttendance.map(\.status))
        let status = (statuses.count == 1 ? statuses.first : nil) ?? "unknown"
        let dateFacts = primaryAttendance.isEmpty ? location : primaryAttendance
        let statedDate = dateFacts.first?.date
        let date = dateFacts.allSatisfy { $0.date == statedDate } ? statedDate : nil
        let people = attendance.filter { !$0.isOwner && !$0.name.isEmpty }.map {
            LocalGraphEventParticipant(entityID: $0.entityID, name: $0.name, date: $0.date, status: $0.status)
        }
        let places = location.filter {
            !$0.name.isEmpty && $0.date == date && (status == "unknown" || $0.status == status)
        }.map(\.name)
        return LocalGraphEvent(id: id, title: title, note: note, date: date, status: status,
                               ownerAttended: status == "confirmed" && !ownerAttendance.isEmpty,
                               participantReferences: Set(people).sorted {
                                   ($0.entityID, $0.date ?? "", $0.status) < ($1.entityID, $1.date ?? "", $1.status)
                               },
                               placeNames: Array(Set(places)).sorted())
    }

    /// event_date contains the stated date. Reject malformed dates and preserve its precision.
    private static func eventDate(_ value: String?) -> String? {
        guard let value else { return nil }
        let parts = value.split(separator: "-", omittingEmptySubsequences: false)
        guard (1...3).contains(parts.count), parts[0].count == 4, let year = Int(parts[0]), (1000...9999).contains(year) else { return nil }
        if parts.count == 1 { return value }
        guard parts[1].count == 2, let month = Int(parts[1]), (1...12).contains(month) else { return nil }
        if parts.count == 2 { return value }
        guard parts[2].count == 2, let day = Int(parts[2]),
              DateComponents(calendar: Calendar(identifier: .gregorian), year: year, month: month, day: day).isValidDate else { return nil }
        return value
    }

    // MARK: - Contact by month

    /// The months `personID` and the owner talked one to one, from the monthly conversation notes in `rel_summaries`.
    /// Nil when the graph has no such record for them, or does not name exactly one owner.
    package func loadContactHistory(personID: String) throws -> LocalGraphContactHistory? {
        try readContactHistories(personID: personID)[personID]
    }

    /// The same record for everyone at once, by person id; with `since`, only the months from that one on.
    package func loadContactHistories(since: String? = nil) throws -> [String: LocalGraphContactHistory] {
        try readContactHistories(since: since)
    }

    private func readContactHistories(personID: String? = nil, since: String? = nil) throws -> [String: LocalGraphContactHistory] {
        guard let source = try contactSource(), personID != source.ownerID, let record = try loadRecordSpan() else { return [:] }
        let sql = """
        SELECT object_entity_id, period, SUM(LENGTH(TRIM(summary))) FROM rel_summaries
        WHERE \(source.condition) AND object_entity_id \(personID == nil ? "<> ?1" : "= ?2") \(since == nil ? "" : "AND period >= ?3")
        GROUP BY object_entity_id, period ORDER BY object_entity_id, period;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { throw LocalGraphV2Error.queryFailed("contact months") }
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, 1, source.ownerID)
        if let personID { bindText(stmt, 2, personID) }
        if let since { bindText(stmt, 3, since) }
        var months: [String: [LocalGraphContactMonth]] = [:]
        while try readNextRow(stmt, cancellable: true) {
            guard let id = columnText(stmt, 0), let ym = columnText(stmt, 1), Self.isMonth(ym) else { continue }
            months[id, default: []].append(LocalGraphContactMonth(ym: ym, noteLength: columnInt(stmt, 2) ?? 0))
        }
        return months.mapValues { LocalGraphContactHistory(months: $0, recordStartYM: record.start, recordEndYM: record.end) }
    }

    /// Every name the graph has for each person, the one it shows first.
    package func loadPersonNames() throws -> [String: [String]] {
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        let tables = try tableNames()
        guard tables.contains("entities"), columnNames(ofKnownTable: "entities").isSuperset(of: ["id", "type", "preferred_name"]) else { return [:] }
        var names: [String: [String]] = [:]
        var queries = ["SELECT id, preferred_name FROM entities WHERE type = 'PERSON';"]
        if tables.contains("entity_names") { queries.append("SELECT n.entity_id, n.name FROM entity_names n JOIN entities e ON e.id = n.entity_id WHERE e.type = 'PERSON';") }
        for sql in queries {
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { throw LocalGraphV2Error.queryFailed("names") }
            defer { sqlite3_finalize(stmt) }
            while try readNextRow(stmt, cancellable: true) {
                if let id = columnText(stmt, 0), let name = columnText(stmt, 1), !name.isEmpty { names[id, default: []].append(name) }
            }
        }
        return names
    }

    /// How many months and the last of them, for everyone at once.
    package func loadContactSpans() throws -> [String: LocalGraphContactSpan] {
        guard let source = try contactSource() else { return [:] }
        let sql = """
        SELECT object_entity_id, COUNT(DISTINCT period), MAX(period) FROM rel_summaries
        WHERE \(source.condition) AND object_entity_id <> ?1
        GROUP BY object_entity_id;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { throw LocalGraphV2Error.queryFailed("contact spans") }
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, 1, source.ownerID)
        var spans: [String: LocalGraphContactSpan] = [:]
        while try readNextRow(stmt, cancellable: true) {
            guard let id = columnText(stmt, 0), let last = columnText(stmt, 2) else { continue }
            spans[id] = LocalGraphContactSpan(monthCount: columnInt(stmt, 1) ?? 0, lastYM: last)
        }
        return spans
    }

    /// The last month with a monthly note of any one-to-one conversation or of the owner's own month: where "lately" ends for this graph.
    package func loadRecordEndYM() throws -> String? { try loadRecordSpan()?.end }

    /// The first and the last month with such a note.
    private func loadRecordSpan() throws -> (start: String, end: String)? {
        guard try contactSource() != nil else { return nil }
        let sql = "SELECT MIN(period), MAX(period) FROM rel_summaries WHERE source IN ('msum_thread', 'msum_ego') AND \(Self.monthCondition);"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { throw LocalGraphV2Error.queryFailed("record end") }
        defer { sqlite3_finalize(stmt) }
        guard try readNextRow(stmt, cancellable: true), let start = columnText(stmt, 0), let end = columnText(stmt, 1) else { return nil }
        return (start, end)
    }

    private static let monthCondition = """
        period GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]' AND substr(period, 6, 2) BETWEEN '01' AND '12'
        """

    private static func isMonth(_ value: String) -> Bool { eventDate(value) == value && value.count == 7 }

    /// The owner, and the rows that are a month of their own conversation with someone (the owner's ID is bound as ?1).
    private func contactSource() throws -> (ownerID: String, condition: String)? {
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        let tables = try Set(tableNames())
        guard tables.isSuperset(of: ["rel_summaries", "entities"]),
              columnNames(ofKnownTable: "rel_summaries").isSuperset(of: ["subject_entity_id", "object_entity_id", "period", "source", "summary"]),
              columnNames(ofKnownTable: "entities").contains("identity_kind") else { return nil }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT id FROM entities WHERE identity_kind = 'owner' LIMIT 2;", -1, &stmt, nil) == SQLITE_OK else { return nil }
        defer { sqlite3_finalize(stmt) }
        var owners: [String] = []
        while try readNextRow(stmt, cancellable: false) {
            if let id = columnText(stmt, 0) { owners.append(id) }
        }
        guard owners.count == 1 else { return nil }
        return (owners[0], "source = 'msum_thread' AND subject_entity_id = ?1 AND TRIM(COALESCE(summary, '')) <> '' AND \(Self.monthCondition)")
    }

    public func loadPlaces(limit: Int = 200) -> [LocalGraphPlace] {
        (try? readPlaces(limit: max(1, min(limit, 2_000)))) ?? []
    }

    public func loadAskPlaces() throws -> [LocalGraphPlace] {
        try readPlaces(compact: true)
    }

    public func loadPlace(id: String) throws -> LocalGraphPlace? {
        try readPlaces(id: id).first
    }

    /// The `person_places` roles that mean "lives there now": the one active or dormant residence the graph keeps per person.
    /// Former residents, planned moves and visitors are not residents.
    public static let currentResidenceRoles = ["active_resident", "dormant_resident"]

    /// Entity statuses the classic page drops: it has no node for them (`loadClassicKGJSON`). `loadHiddenPeople` lists them.
    private static let classicHiddenStatuses = ["suppressed", "deleted", "noise", "hidden", "dropped"]

    /// Every place where someone lives now, with the ids of the people who live there, from the graph's residence ties by place id.
    /// Empty when the graph has no `person_places` table; callers that need to tell the two apart ask `tableNames()`.
    public func loadPlaceResidents() throws -> [LocalGraphPlaceResidents] {
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        let tables = try Set(tableNames())
        guard tables.contains("person_places") else { return [] }
        let roles = Self.currentResidenceRoles.map { "'\($0)'" }.joined(separator: ", ")
        let placeCols = tables.contains("places_geo") ? columnNames(ofKnownTable: "places_geo") : []
        let nameSelect = placeCols.contains("display_name") ? "pg.display_name" : "NULL"
        let metroSelect = placeCols.contains("metro_name") ? "pg.metro_name" : "NULL"
        let placeJoin = placeCols.contains("place_id") ? "LEFT JOIN places_geo pg ON pg.place_id = pp.metro_id" : ""
        let nodeSelect: String
        let nodeJoin: String
        if tables.contains("entities") {
            let hidden = Self.classicHiddenStatuses.map { "'\($0)'" }.joined(separator: ", ")
            let status = columnNames(ofKnownTable: "entities").contains("status") ? "LOWER(COALESCE(e.status, 'named'))" : "'named'"
            nodeSelect = "CASE WHEN e.id IS NULL OR \(status) IN (\(hidden)) THEN 0 ELSE 1 END"
            nodeJoin = "LEFT JOIN entities e ON e.id = pp.metro_id"
        } else {
            nodeSelect = "0"
            nodeJoin = ""
        }
        let sql = """
        SELECT pp.metro_id, \(nameSelect), \(metroSelect), pp.display_place, pp.person_id, \(nodeSelect)
        FROM person_places pp
        \(placeJoin)
        \(nodeJoin)
        WHERE pp.role IN (\(roles))
        ORDER BY pp.metro_id ASC, pp.person_id ASC;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw LocalGraphV2Error.queryFailed("place residents")
        }
        defer { sqlite3_finalize(stmt) }

        var order: [String] = []
        var rows: [String: (name: String, metro: String?, people: [String], known: Set<String>, node: Bool)] = [:]
        while try readNextRow(stmt, cancellable: false) {
            guard let placeID = columnText(stmt, 0), let personID = columnText(stmt, 4) else { continue }
            if rows[placeID] == nil {
                let name = [columnText(stmt, 1), columnText(stmt, 3)]
                    .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .first { !$0.isEmpty } ?? placeID
                rows[placeID] = (name, columnText(stmt, 2), [], [], (columnInt(stmt, 5) ?? 0) != 0)
                order.append(placeID)
            }
            if rows[placeID]?.known.insert(personID).inserted == true { rows[placeID]?.people.append(personID) }
        }
        return order.compactMap { id in
            rows[id].map { LocalGraphPlaceResidents(id: id, displayName: $0.name, metroName: $0.metro, personIDs: $0.people, hasGraphNode: $0.node) }
        }
    }

    /// The city each place counts as: its metro, as for the people who live there (`loadPlaceResidents`), else its city, else itself when it is one.
    /// A state, a country, or a place whose city is not known is not in it. Nil when the graph has no `places_geo` table.
    public func loadCityOfPlaces() throws -> [String: String]? {
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        guard try tableNames().contains("places_geo") else { return nil }
        let columns = columnNames(ofKnownTable: "places_geo")
        func column(_ name: String) -> String { columns.contains(name) ? "NULLIF(TRIM(\(name)), '')" : "NULL" }
        let sql = """
        SELECT place_id, COALESCE(\(column("metro_id")), \(column("canonical_city_id")), CASE WHEN LOWER(granularity) IN ('city', 'metro') THEN place_id END)
        FROM places_geo;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { throw LocalGraphV2Error.queryFailed("cities of places") }
        defer { sqlite3_finalize(stmt) }
        var cities: [String: String] = [:]
        while try readNextRow(stmt, cancellable: false) {
            if let place = columnText(stmt, 0), let city = columnText(stmt, 1) { cities[place] = city }
        }
        return cities
    }

    /// The people who live somewhere now (see `currentResidenceRoles`), in compact form: no relationship counts, bios clipped.
    /// Empty when the graph has no `person_places` table.
    public func loadResidentPeople() throws -> [LocalGraphPerson] {
        try readPeople(compact: true, residentsOnly: true)
    }

    /// The ids of the entities the classic graph page has a node for (every entity but the ones whose status the page drops).
    public func loadGraphNodeIDs() throws -> Set<String> {
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        guard try tableNames().contains("entities") else { return [] }
        let hidden = Self.classicHiddenStatuses.map { "'\($0)'" }.joined(separator: ", ")
        let status = columnNames(ofKnownTable: "entities").contains("status") ? "LOWER(COALESCE(status, 'named'))" : "'named'"
        let sql = "SELECT id FROM entities WHERE \(status) NOT IN (\(hidden));"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw LocalGraphV2Error.queryFailed("graph node ids")
        }
        defer { sqlite3_finalize(stmt) }
        var ids: Set<String> = []
        while try readNextRow(stmt, cancellable: false) {
            if let id = columnText(stmt, 0), !id.isEmpty { ids.insert(id) }
        }
        return ids
    }

    private func readPlaces(limit: Int? = nil, id: String? = nil, compact: Bool = false) throws -> [LocalGraphPlace] {
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        let tables = try Set(tableNames())
        guard tables.contains("places_geo") else { return [] }
        let personPlaceStats = compact ? [:] : loadPersonPlaceStats(tables: tables, placeID: id)
        let condition = id == nil ? "" : "WHERE place_id = ?1"

        let sql = """
        SELECT
            place_id,
            preferred_name,
            granularity,
            metro_name,
            display_name
        FROM places_geo \(condition)
        ORDER BY is_parent_region ASC, display_name ASC;
        """

        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw LocalGraphV2Error.queryFailed("places")
        }
        defer { sqlite3_finalize(stmt) }
        if let id { bindText(stmt, 1, id) }

        var places: [LocalGraphPlace] = []
        while try readNextRow(stmt, cancellable: compact || id != nil) {
            guard let placeID = columnText(stmt, 0) else { continue }
            let preferredName = columnText(stmt, 1) ?? placeID
            let granularity = columnText(stmt, 2) ?? "unknown"
            let metroName = columnText(stmt, 3)
            let displayName = columnText(stmt, 4) ?? preferredName
            let stats = personPlaceStats[placeID]

            places.append(LocalGraphPlace(
                id: placeID,
                displayName: displayName,
                metroName: metroName,
                granularity: granularity,
                role: stats?.dominantRole,
                peopleCount: stats?.personIDs.count ?? 0
            ))
        }

        places.sort { lhs, rhs in
            if lhs.peopleCount != rhs.peopleCount {
                return lhs.peopleCount > rhs.peopleCount
            }
            return lhs.displayName.localizedCaseInsensitiveCompare(rhs.displayName) == .orderedAscending
        }
        return limit.map { Array(places.prefix($0)) } ?? places
    }

    /// Full lookup sees all attribute records. Person drill-in binds a single entity ID.
    /// For everyone at once, long values are cut unless `wholeValues` asks for all of them.
    public func loadAskAttributes(entityID: String? = nil, wholeValues: Bool = false) throws -> [LocalGraphAttribute] {
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        guard try tableNames().contains("entity_attributes") else { return [] }
        let condition = entityID == nil ? "" : "WHERE entity_id = ?1"
        let value = entityID == nil && !wholeValues ? "SUBSTR(value, 1, 2000)" : "value"
        let sql = """
        SELECT id, entity_id, kind, \(value), observed_ym, status
        FROM entity_attributes \(condition)
        ORDER BY entity_id, observed_ym DESC, id;
        """
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK else {
            throw LocalGraphV2Error.queryFailed("attributes")
        }
        defer { sqlite3_finalize(statement) }
        if let entityID { bindText(statement, 1, entityID) }
        var rows: [LocalGraphAttribute] = []
        while try readNextRow(statement, cancellable: true) {
            guard let id = columnText(statement, 0), let entity = columnText(statement, 1),
                  let kind = columnText(statement, 2), let value = columnText(statement, 3) else { continue }
            rows.append(LocalGraphAttribute(id: id, entityID: entity, kind: kind, value: value,
                                            observedYM: columnText(statement, 4), status: columnText(statement, 5) ?? "active"))
        }
        return rows
    }

    /// Reads `graph_manifest` safely into a flat `[String: String]` summary map.
    public func loadManifestSummary() -> [String: String] {
        guard let db,
              let tables = try? Set(tableNames()),
              tables.contains("graph_manifest") else {
            return [:]
        }
        let cols = columnNames(ofKnownTable: "graph_manifest")
        if cols.contains("manifest_json") {
            // Row id = 1 holds the graph manifest; row id = 2 carries the provenance verification code.
            let sql = "SELECT manifest_json FROM graph_manifest WHERE id = 1 LIMIT 1;"
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
                return [:]
            }
            defer { sqlite3_finalize(stmt) }
            guard sqlite3_step(stmt) == SQLITE_ROW,
                  let jsonStr = columnText(stmt, 0),
                  let obj = try? StrictJSONParser.parseObject(Data(jsonStr.utf8), maxBytes: 2_097_152, maxDepth: 32) else {
                return [:]
            }
            var summary: [String: String] = [:]
            for (key, value) in obj {
                switch value {
                case .null:
                    continue
                case .string(let s):
                    summary[key] = s
                case .int(let n):
                    summary[key] = String(n)
                case .double(let d):
                    summary[key] = String(d)
                case .bool(let b):
                    summary[key] = b ? "true" : "false"
                case .array, .object:
                    if let rendered = String(data: CanonicalJSON.encode(value), encoding: .utf8) {
                        summary[key] = rendered
                    }
                }
            }
            return summary
        }

        if cols.contains("key") && cols.contains("value") {
            let sql = "SELECT key, value FROM graph_manifest;"
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
                return [:]
            }
            defer { sqlite3_finalize(stmt) }
            var summary: [String: String] = [:]
            while sqlite3_step(stmt) == SQLITE_ROW {
                if let k = columnText(stmt, 0), let v = columnText(stmt, 1) {
                    summary[k] = v
                }
            }
            return summary
        }
        return [:]
    }

    // MARK: - Private SQLite Helpers

    private func columnNames(ofKnownTable table: String) -> Set<String> {
        guard let db else { return [] }
        let escaped = table.replacingOccurrences(of: "\"", with: "\"\"")
        let sql = "PRAGMA table_info(\"\(escaped)\");"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            return []
        }
        defer { sqlite3_finalize(stmt) }
        var cols: Set<String> = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            if let name = columnText(stmt, 1) {
                cols.insert(name)
            }
        }
        return cols
    }

    private func loadEdgeCountsByEntity(tables: Set<String>, entityID: String? = nil) -> (relCounts: [String: Int], msgCounts: [String: Int]) {
        guard let db, tables.contains("edges_with_status") else { return ([:], [:]) }
        let cols = columnNames(ofKnownTable: "edges_with_status")
        guard cols.contains("subject_entity_id"), cols.contains("object_entity_id") else {
            return ([:], [:])
        }
        let seenExpr = cols.contains("seen_count") ? "COALESCE(seen_count, 0)" : "0"
        let msgExpr = cols.contains("evidence_messages") ? "COALESCE(evidence_messages, 0)" : "0"
        let condition = entityID == nil ? "" : "WHERE subject_entity_id = ?1 OR object_entity_id = ?1"
        let sql = "SELECT subject_entity_id, object_entity_id, \(seenExpr), \(msgExpr) FROM edges_with_status \(condition);"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            return ([:], [:])
        }
        defer { sqlite3_finalize(stmt) }
        if let entityID { bindText(stmt, 1, entityID) }
        var relCounts: [String: Int] = [:]
        var msgCounts: [String: Int] = [:]
        while sqlite3_step(stmt) == SQLITE_ROW {
            guard let subj = columnText(stmt, 0), let obj = columnText(stmt, 1) else { continue }
            let seen = columnCount(stmt, 2)
            let evMsg = columnCount(stmt, 3)
            let msgWeight = max(evMsg, seen)
            relCounts[subj, default: 0] += 1
            msgCounts[subj] = Self.addCounts(msgCounts[subj], msgWeight)
            if obj != subj {
                relCounts[obj, default: 0] += 1
                msgCounts[obj] = Self.addCounts(msgCounts[obj], msgWeight)
            }
        }
        return (relCounts, msgCounts)
    }

    private func loadRelationshipSummaries(forEntityID entityID: String, tables: Set<String>) -> [String: String] {
        guard let db, tables.contains("rel_summaries") else { return [:] }
        let sql = """
        SELECT subject_entity_id, object_entity_id, period, summary
        FROM rel_summaries
        WHERE subject_entity_id = ?1 OR object_entity_id = ?1
        ORDER BY period DESC, id ASC;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            return [:]
        }
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, 1, entityID)

        var summaries: [String: String] = [:]
        while sqlite3_step(stmt) == SQLITE_ROW {
            guard let subj = columnText(stmt, 0),
                  let obj = columnText(stmt, 1),
                  let text = columnText(stmt, 3),
                  !text.isEmpty else {
                continue
            }
            let otherID = (subj == entityID) ? obj : subj
            if summaries[otherID] == nil {
                summaries[otherID] = text
            }
        }
        return summaries
    }

    private func loadFirstEntityNames() -> [String: String] {
        guard let db else { return [:] }
        let sql = "SELECT entity_id, name FROM entity_names;"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            return [:]
        }
        defer { sqlite3_finalize(stmt) }
        var map: [String: String] = [:]
        while sqlite3_step(stmt) == SQLITE_ROW {
            if let eid = columnText(stmt, 0), let name = columnText(stmt, 1), !name.isEmpty, map[eid] == nil {
                map[eid] = name
            }
        }
        return map
    }

    private struct PersonPlaceAggregation {
        var personIDs: Set<String> = []
        var roles: Set<String> = []

        var dominantRole: String? {
            let priority = [
                "active_resident",
                "dormant_resident",
                "frequent_visitor",
                "planned_resident",
                "planned_visitor",
                "former_resident",
            ]
            for role in priority where roles.contains(role) {
                return role
            }
            return roles.sorted().first
        }
    }

    private func loadPersonPlaceStats(tables: Set<String>, placeID: String? = nil) -> [String: PersonPlaceAggregation] {
        guard let db, tables.contains("person_places") else { return [:] }
        let condition = placeID == nil ? "" : "WHERE metro_id = ?1"
        let sql = "SELECT metro_id, role, person_id FROM person_places \(condition);"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            return [:]
        }
        defer { sqlite3_finalize(stmt) }
        if let placeID { bindText(stmt, 1, placeID) }
        var stats: [String: PersonPlaceAggregation] = [:]
        while sqlite3_step(stmt) == SQLITE_ROW {
            guard let metroID = columnText(stmt, 0),
                  let role = columnText(stmt, 1),
                  let personID = columnText(stmt, 2) else {
                continue
            }
            var agg = stats[metroID] ?? PersonPlaceAggregation()
            agg.personIDs.insert(personID)
            agg.roles.insert(role)
            stats[metroID] = agg
        }
        return stats
    }

    private func readNextRow(_ stmt: OpaquePointer?, cancellable: Bool) throws -> Bool {
        if cancellable { try Task.checkCancellation() }
        switch sqlite3_step(stmt) {
        case SQLITE_ROW: return true
        case SQLITE_DONE: return false
        case let code: throw Self.rowScanError(code: code, extendedCode: sqlite3_extended_errcode(sqlite3_db_handle(stmt)))
        }
    }

    /// The error for a step that failed with `code` (the connection's `extendedCode` says more): a sort that spills to a temporary file
    /// fails with SQLITE_FULL on a full disk, or with an I/O error on the write or truncate of that file (what a quota gives). Any other
    /// failure is the plain "row scan" one, except a statement stopped by `StatementLimit`.
    static func rowScanError(code: Int32, extendedCode: Int32) -> LocalGraphV2Error {
        let ioErrWrite = SQLITE_IOERR | (3 << 8)
        let ioErrTruncate = SQLITE_IOERR | (6 << 8)
        if code & 0xFF == SQLITE_FULL { return .diskFull }
        if code & 0xFF == SQLITE_IOERR, extendedCode == ioErrWrite || extendedCode == ioErrTruncate { return .diskFull }
        if code & 0xFF == SQLITE_INTERRUPT { return .queryFailed("time limit") }
        return .queryFailed("row scan")
    }

    private func bindText(_ stmt: OpaquePointer?, _ index: Int32, _ value: String) {
        _ = value.withCString { cStr in
            sqlite3_bind_text(stmt, index, cStr, -1, sqliteTransient)
        }
    }

    private func columnText(_ stmt: OpaquePointer?, _ index: Int32) -> String? {
        guard sqlite3_column_type(stmt, index) != SQLITE_NULL,
              let cStr = sqlite3_column_text(stmt, index) else {
            return nil
        }
        return String(cString: cStr)
    }

    private func columnInt(_ stmt: OpaquePointer?, _ index: Int32) -> Int? {
        guard sqlite3_column_type(stmt, index) != SQLITE_NULL else { return nil }
        return Int(sqlite3_column_int64(stmt, index))
    }

    /// How many there are of something, as the file says. It can say any number, so one that no count can be is brought to the nearest that can.
    private func columnCount(_ stmt: OpaquePointer?, _ index: Int32) -> Int {
        min(max(0, columnInt(stmt, index) ?? 0), 1_000_000_000)
    }

    /// Adds without overflowing, which would stop the app.
    static func addCounts(_ total: Int?, _ more: Int) -> Int {
        let (sum, overflow) = (total ?? 0).addingReportingOverflow(more)
        return overflow ? .max : sum
    }

    private func columnDouble(_ stmt: OpaquePointer?, _ index: Int32) -> Double? {
        guard sqlite3_column_type(stmt, index) != SQLITE_NULL else { return nil }
        return sqlite3_column_double(stmt, index)
    }

    private func parseStringArrayJSON(_ raw: String?) -> [String] {
        guard let raw, !raw.isEmpty,
              let parsed = try? StrictJSONParser.parse(Data(raw.utf8), maxBytes: 65_536, maxDepth: 8),
              let arr = parsed.stringArrayValue else {
            return []
        }
        return arr
    }

    private func rowCount(forValidatedTable table: String) throws -> Int64 {
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        let escaped = table.replacingOccurrences(of: "\"", with: "\"\"")
        let sql = "SELECT COUNT(*) FROM \"\(escaped)\";"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw LocalGraphV2Error.queryFailed(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(stmt) }
        guard try readNextRow(stmt, cancellable: false) else {
            throw LocalGraphV2Error.queryFailed("no count row")
        }
        return sqlite3_column_int64(stmt, 0)
    }

    private func readSchemaVersionIfPresent(existingTables: Set<String>) throws -> String? {
        guard let db else { return nil }
        let metaTable = existingTables.contains("schema_meta") ? "schema_meta"
            : (existingTables.contains("meta") ? "meta" : nil)
        guard let metaTable else { return nil }
        let sql = "SELECT value FROM \"\(metaTable)\" WHERE key = 'schema_version' LIMIT 1;"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return nil }
        defer { sqlite3_finalize(stmt) }
        if sqlite3_step(stmt) == SQLITE_ROW, let cStr = sqlite3_column_text(stmt, 0) {
            return String(cString: cStr)
        }
        return nil
    }

    // MARK: - Classic Clickable KG JSON Export

    private struct ClassicEntityRow {
        let id: String
        let type: String
        let preferredName: String
        let status: String
        let identityKind: String?
        let isGlobal: Bool
        let note: String?
    }

    private struct ClassicPersonCardRow {
        let preferredName: String?
        let identityKind: String?
        let isGlobal: Bool?
        let shortBio: String?
        let birthdayMMDD: String?
        let allergies: [String]
        let diet: [String]
        let currentCity: String?
        let currentWork: String?
        let currentSchool: String?
        let currentPartner: String?
        let currentPartnerStatus: String?
        let isUnresolvedHandle: Bool
    }

    private struct ClassicEdgeRow {
        let s: String
        let o: String
        let subject: String
        let object: String
        let predicate: String
        let qualifier: String?
        let qualifierInverse: String?
        let status: String
        let from: String
        let to: String
        let startedOn: String
        let startedOnSource: String
        let endedOn: String
        let endedBy: String
        let isStalePlan: Bool
        let messages: Int
    }

    private struct ClassicCardFieldItem {
        let id: String?
        let name: String
        var status: String
        var since: String
        var sinceSource: String
        var until: String
        var endedBy: String
        var note: String
        var mentions: Int
        var lastSortKey: String
    }

    private struct ClassicSummaryEntry: Hashable {
        let period: String
        let kind: String
        let text: String
    }

    private struct ClassicBioRow {
        let longDescription: String?
        let fullHistory: [LocalGraphChapter]
    }

    private static let classicRoleWords: [String: String] = [
        "aunt_uncle": "aunt or uncle",
        "niece_nephew": "niece or nephew",
        "in_law": "in-law",
        "grandparent": "grandparent",
        "grandchild": "grandchild",
        "sibling": "sibling",
        "cousin": "cousin",
        "mother": "mother",
        "father": "father",
        "parent": "parent",
        "child": "child",
        "other": "relative",
        "dating": "dating",
        "engaged": "engaged",
        "married": "married",
        "broken_up": "broke up",
        "divorced": "divorced",
    ]

    private static let classicCardFields: [(label: String, predicate: String)] = [
        ("Partner", "romantic"),
        ("Family", "family_of"),
        ("Lives in", "lives_in"),
        ("From", "from_place"),
        ("Works at", "works_at"),
        ("Studied at", "studied_at"),
        ("Groups", "member_of"),
        ("Where", "event_location"),
    ]

    private static let classicNoteFooterPrefixes: [String] = [
        "Birthday:", "Possible birthdays:", "Allergies:", "Diet:",
        "Preferences:", "Restrictions:", "Expertise:", "Habits:",
        "Roles:", "Education details:",
    ]

    /// Exports ALL entity types, bios, person cards, relationship summaries, and edges from `graph.db`
    /// as UTF-8 JSON (`{"entities":[...],"edges":[...]}`) compatible with `ClassicKGHTMLRenderer`.
    /// Degrades cleanly on Schema v1 databases where optional Schema v2 tables are absent.
    public func loadClassicKGJSON(ownerNameHint: String? = nil) throws -> Data {
        try Task.checkCancellation()
        guard let db else { throw LocalGraphV2Error.openFailed("database closed") }
        let tables = try Set(tableNames())
        guard tables.contains("entities") else {
            return Data("{\"edges\":[],\"entities\":[]}".utf8)
        }

        let manifest = loadManifestSummary()
        let manifestOwnerID = manifest["owner_id"]?.trimmingCharacters(in: .whitespacesAndNewlines)

        let rawEntities = try loadAllClassicEntities(db: db)
        let aliasesByID = tables.contains("entity_names") ? loadAllClassicEntityNames(db: db) : [:]
        let biosByID = tables.contains("entity_bios") ? loadAllClassicBios(db: db) : [:]
        let metricsByID = tables.contains("entity_metrics") ? loadAllClassicMetrics(db: db) : [:]
        let cardsByID = tables.contains("person_cards") ? loadAllClassicPersonCards(db: db) : [:]

        // Resolve owner entity ID before filtering so owner is never dropped.
        let ownerID: String? = rawEntities.first(where: { ent in
            let idKind = (cardsByID[ent.id]?.identityKind ?? ent.identityKind ?? "").lowercased()
            return idKind == "owner" || ent.id == manifestOwnerID || ent.id == "owner"
        })?.id

        let suppressedStatuses = Set(Self.classicHiddenStatuses)
        var survivingEntities: [ClassicEntityRow] = []
        survivingEntities.reserveCapacity(rawEntities.count)
        for ent in rawEntities {
            let isOwner = (ent.id == ownerID)
            if !isOwner, suppressedStatuses.contains(ent.status.lowercased()) {
                continue
            }
            survivingEntities.append(ent)
        }

        let trimmedOwnerHint = ownerNameHint?.trimmingCharacters(in: .whitespacesAndNewlines)
        var entityNameByID: [String: String] = [:]
        var entityTypeByID: [String: String] = [:]
        entityNameByID.reserveCapacity(survivingEntities.count)
        entityTypeByID.reserveCapacity(survivingEntities.count)
        for ent in survivingEntities {
            let cardName = cardsByID[ent.id]?.preferredName?.trimmingCharacters(in: .whitespacesAndNewlines)
            var displayName = (cardName?.isEmpty == false ? cardName : nil) ?? ent.preferredName
            if ent.id == ownerID,
               let hint = trimmedOwnerHint, !hint.isEmpty {
                let low = displayName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if low.isEmpty || low == "owner" || low == "you" || low == ent.id.lowercased() {
                    displayName = hint
                }
            }
            if displayName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                displayName = ent.id == ownerID ? "You" : ent.id
            }
            entityNameByID[ent.id] = displayName
            entityTypeByID[ent.id] = ent.type
        }

        let rawEdges: [ClassicEdgeRow]
        if tables.contains("edges_with_status") {
            rawEdges = try loadAllClassicEdges(
                db: db,
                entityNameByID: entityNameByID
            )
        } else {
            rawEdges = []
        }

        let summariesByEntity = tables.contains("rel_summaries")
            ? loadAllClassicSummaries(db: db, survivingIDs: Set(entityNameByID.keys), ownerID: ownerID)
            : [:]

        // Derive card.fields cleanly from edges_with_status.
        let cardFieldsByEntity = Self.buildClassicCardFields(
            edges: rawEdges,
            entityTypeByID: entityTypeByID,
            entityNameByID: entityNameByID,
            cardsByID: cardsByID,
            hiddenNames: try loadHiddenPeople().names
        )

        // Compute deterministic PageRank fallback for graphs without entity_metrics (or entities omitted from entity_metrics).
        let fallbackRanks = Self.computeClassicPageRank(
            entityIDs: survivingEntities.map(\.id),
            edges: rawEdges,
            ownerID: ownerID
        )
        let maxStoredMetric = metricsByID.values.map(\.pagerank).filter { $0.isFinite && $0 > 0 }.max() ?? 0.0

        var entityValues: [StrictJSONValue] = []
        entityValues.reserveCapacity(survivingEntities.count)

        for ent in survivingEntities {
            let isOwner = (ent.id == ownerID)
            let name = entityNameByID[ent.id] ?? ent.preferredName
            let cardRow = cardsByID[ent.id]
            let metric = metricsByID[ent.id]

            let rawIdentityKind = (cardRow?.identityKind ?? ent.identityKind ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let isGlobal = cardRow?.isGlobal ?? metric?.isGlobal ?? ent.isGlobal

            let identity: String
            let kind: String
            if isOwner {
                identity = "owner"
                kind = "key"
            } else if rawIdentityKind == "contact" {
                identity = "contact"
                kind = "key"
            } else if rawIdentityKind == "local" || !isGlobal {
                identity = "local"
                kind = "local"
            } else {
                identity = "shared"
                kind = "shared"
            }

            let pagerank: Double
            if let m = metric, m.pagerank.isFinite, m.pagerank > 0 {
                pagerank = m.pagerank
            } else if isOwner, maxStoredMetric > 0 {
                pagerank = max(maxStoredMetric * 1.15, fallbackRanks[ent.id] ?? 0.0)
            } else {
                pagerank = fallbackRanks[ent.id] ?? 0.0
            }

            let noteSplit = Self.splitClassicEntityNote(ent.note)
            let shortBio = Self.firstNonEmpty([cardRow?.shortBio, noteSplit.short])
            let bioRow = biosByID[ent.id]
            let longBio = Self.firstNonEmpty([bioRow?.longDescription, noteSplit.long])

            var dict: [String: StrictJSONValue] = [
                "id": .string(ent.id),
                "name": .string(name),
                "type": .string(ent.type),
                "identity": .string(identity),
                "kind": .string(kind),
                "names": .array((aliasesByID[ent.id] ?? []).map { .string($0) }),
                "descriptions": .array([]),
                "pagerank": .double(pagerank.isFinite ? pagerank : 0.0),
            ]
            if let shortBio {
                dict["description"] = .string(shortBio)
            }
            if let longBio {
                dict["long_description"] = .string(longBio)
            } else if shortBio != nil {
                dict["long_description"] = .string("")
            }

            var cardObj: [String: StrictJSONValue] = [:]
            if let bday = cardRow?.birthdayMMDD?.trimmingCharacters(in: .whitespacesAndNewlines), !bday.isEmpty {
                cardObj["birthday"] = .string(bday)
            }
            if let allergies = cardRow?.allergies, !allergies.isEmpty {
                cardObj["allergies"] = .array(allergies.map { .string($0) })
            }
            if let diet = cardRow?.diet, !diet.isEmpty {
                cardObj["diet"] = .array(diet.map { .string($0) })
            }
            if let fields = cardFieldsByEntity[ent.id], !fields.isEmpty {
                cardObj["fields"] = .array(fields)
            }
            if !cardObj.isEmpty {
                dict["card"] = .object(cardObj)
            }

            if let summaries = summariesByEntity[ent.id], !summaries.isEmpty {
                dict["summaries"] = .array(summaries.map { s in
                    .object([
                        "period": .string(s.period),
                        "kind": .string(s.kind),
                        "text": .string(s.text),
                    ])
                })
            }

            if let chapters = bioRow?.fullHistory, !chapters.isEmpty {
                dict["full_history"] = .array(chapters.map { ch in
                    .object([
                        "period": .string(ch.period),
                        "title": .string(ch.title),
                        "summary": .string(ch.summary),
                    ])
                })
            }

            entityValues.append(.object(dict))
        }

        var edgeValues: [StrictJSONValue] = []
        edgeValues.reserveCapacity(rawEdges.count)
        for edge in rawEdges {
            var flags: [String] = []
            if let qual = edge.qualifier?.trimmingCharacters(in: .whitespacesAndNewlines), !qual.isEmpty {
                flags.append(qual)
            }
            if edge.isStalePlan {
                flags.append("stale_plan")
            }
            edgeValues.append(.object([
                "s": .string(edge.s),
                "o": .string(edge.o),
                "subject": .string(edge.subject),
                "object": .string(edge.object),
                "predicate": .string(edge.predicate),
                "status": .string(edge.status),
                "from": .string(edge.from),
                "to": .string(edge.to),
                "started_on": .string(edge.startedOn),
                "started_on_source": .string(edge.startedOnSource),
                "ended_on": .string(edge.endedOn),
                "ended_by": .string(edge.endedBy),
                "flags": .array(flags.map { .string($0) }),
                "messages": .int(Int64(edge.messages)),
            ]))
        }

        return CanonicalJSON.encode(.object([
            "entities": .array(entityValues),
            "edges": .array(edgeValues),
        ]))
    }

    private func loadAllClassicEntities(db: OpaquePointer) throws -> [ClassicEntityRow] {
        let cols = columnNames(ofKnownTable: "entities")
        guard cols.contains("id") else { return [] }

        let typeExpr: String
        if cols.contains("type") {
            typeExpr = "COALESCE(NULLIF(type, ''), 'PERSON')"
        } else if cols.contains("kind") {
            typeExpr = "COALESCE(NULLIF(kind, ''), 'PERSON')"
        } else {
            typeExpr = "'PERSON'"
        }

        let nameExpr: String
        if cols.contains("preferred_name") {
            nameExpr = "COALESCE(NULLIF(preferred_name, ''), id)"
        } else if cols.contains("name") {
            nameExpr = "COALESCE(NULLIF(name, ''), id)"
        } else {
            nameExpr = "id"
        }

        let statusExpr = cols.contains("status") ? "COALESCE(status, 'named')" : "'named'"
        let idKindExpr = cols.contains("identity_kind") ? "identity_kind" : "NULL"
        let isGlobalExpr = cols.contains("is_global") ? "COALESCE(is_global, 1)" : "1"
        let noteExpr = cols.contains("note") ? "note" : "NULL"

        let sql = """
        SELECT id, \(typeExpr), \(nameExpr), \(statusExpr), \(idKindExpr), \(isGlobalExpr), \(noteExpr)
        FROM entities
        ORDER BY id ASC;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw LocalGraphV2Error.queryFailed("classic entities")
        }
        defer { sqlite3_finalize(stmt) }

        var rows: [ClassicEntityRow] = []
        while try readNextRow(stmt, cancellable: true) {
            guard let id = columnText(stmt, 0), !id.isEmpty else { continue }
            let rawType = (columnText(stmt, 1) ?? "PERSON").trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            let type = rawType.isEmpty ? "PERSON" : rawType
            let name = columnText(stmt, 2) ?? id
            let status = columnText(stmt, 3) ?? "named"
            let idKind = columnText(stmt, 4)
            let isGlobal = (columnInt(stmt, 5) ?? 1) != 0
            let note = columnText(stmt, 6)
            rows.append(ClassicEntityRow(
                id: id,
                type: type,
                preferredName: name,
                status: status,
                identityKind: idKind,
                isGlobal: isGlobal,
                note: note
            ))
        }
        return rows
    }

    private func loadAllClassicEntityNames(db: OpaquePointer) -> [String: [String]] {
        let cols = columnNames(ofKnownTable: "entity_names")
        guard cols.contains("entity_id"), cols.contains("name") else { return [:] }
        let sql = "SELECT entity_id, name FROM entity_names ORDER BY entity_id ASC, name ASC;"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return [:] }
        defer { sqlite3_finalize(stmt) }

        var map: [String: [String]] = [:]
        var seen: [String: Set<String>] = [:]
        while sqlite3_step(stmt) == SQLITE_ROW {
            guard let eid = columnText(stmt, 0), !eid.isEmpty,
                  let rawName = columnText(stmt, 1) else { continue }
            let name = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty else { continue }
            let key = name.lowercased()
            if seen[eid, default: []].insert(key).inserted {
                map[eid, default: []].append(name)
            }
        }
        return map
    }

    private func loadAllClassicBios(db: OpaquePointer) -> [String: ClassicBioRow] {
        let cols = columnNames(ofKnownTable: "entity_bios")
        guard cols.contains("entity_id") else { return [:] }
        let hasLong = cols.contains("long_description")
        let hasMilestones = cols.contains("milestones_json")
        guard hasLong || hasMilestones else { return [:] }
        let longExpr = hasLong ? "long_description" : "NULL"
        let msExpr = hasMilestones ? "milestones_json" : "NULL"
        let sql = "SELECT entity_id, \(longExpr), \(msExpr) FROM entity_bios;"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return [:] }
        defer { sqlite3_finalize(stmt) }

        var map: [String: ClassicBioRow] = [:]
        while sqlite3_step(stmt) == SQLITE_ROW {
            guard let eid = columnText(stmt, 0), !eid.isEmpty else { continue }
            let rawBio = columnText(stmt, 1)?.trimmingCharacters(in: .whitespacesAndNewlines)
            let bio = (rawBio?.isEmpty == false) ? rawBio : nil
            let chapters = Self.parseClassicFullHistoryChapters(columnText(stmt, 2))
            if bio != nil || !chapters.isEmpty {
                map[eid] = ClassicBioRow(longDescription: bio, fullHistory: chapters)
            }
        }
        return map
    }

    private static func parseClassicFullHistoryChapters(_ raw: String?) -> [LocalGraphChapter] {
        guard let raw = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty,
              let data = raw.data(using: .utf8),
              let arr = (try? JSONSerialization.jsonObject(with: data)) as? [[String: Any]] else {
            return []
        }
        var chapters: [LocalGraphChapter] = []
        for item in arr {
            let kind = (item["kind"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            guard kind == "chapter" else { continue }
            let summary = (item["summary"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard !summary.isEmpty else { continue }
            let period = (item["period"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let title = (item["title"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            chapters.append(LocalGraphChapter(period: period, title: title, summary: summary))
        }
        return chapters
    }

    private func loadAllClassicMetrics(db: OpaquePointer) -> [String: (pagerank: Double, isGlobal: Bool?)] {
        let cols = columnNames(ofKnownTable: "entity_metrics")
        guard cols.contains("entity_id"), cols.contains("pagerank") else { return [:] }
        let globExpr = cols.contains("is_global") ? "is_global" : "NULL"
        let sql = "SELECT entity_id, pagerank, \(globExpr) FROM entity_metrics;"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return [:] }
        defer { sqlite3_finalize(stmt) }

        var map: [String: (pagerank: Double, isGlobal: Bool?)] = [:]
        while sqlite3_step(stmt) == SQLITE_ROW {
            guard let eid = columnText(stmt, 0), !eid.isEmpty else { continue }
            let pr = columnDouble(stmt, 1) ?? 0.0
            let isGlob = columnInt(stmt, 2).map { $0 != 0 }
            map[eid] = (pr, isGlob)
        }
        return map
    }

    private func loadAllClassicPersonCards(db: OpaquePointer) -> [String: ClassicPersonCardRow] {
        let cols = columnNames(ofKnownTable: "person_cards")
        guard cols.contains("entity_id") else { return [:] }

        func optCol(_ name: String) -> String { cols.contains(name) ? name : "NULL" }
        let sql = """
        SELECT
            entity_id,
            \(optCol("preferred_name")),
            \(optCol("identity_kind")),
            \(optCol("is_global")),
            \(optCol("short_bio")),
            \(optCol("birthday_mmdd")),
            \(optCol("allergies_json")),
            \(optCol("diet_json")),
            \(optCol("current_city")),
            \(optCol("current_work")),
            \(optCol("current_school")),
            \(optCol("current_partner")),
            \(optCol("current_partner_status")),
            \(optCol("is_unresolved_handle"))
        FROM person_cards;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return [:] }
        defer { sqlite3_finalize(stmt) }

        var map: [String: ClassicPersonCardRow] = [:]
        while sqlite3_step(stmt) == SQLITE_ROW {
            guard let eid = columnText(stmt, 0), !eid.isEmpty else { continue }
            map[eid] = ClassicPersonCardRow(
                preferredName: columnText(stmt, 1),
                identityKind: columnText(stmt, 2),
                isGlobal: columnInt(stmt, 3).map { $0 != 0 },
                shortBio: columnText(stmt, 4),
                birthdayMMDD: columnText(stmt, 5),
                allergies: parseStringArrayJSON(columnText(stmt, 6)),
                diet: parseStringArrayJSON(columnText(stmt, 7)),
                currentCity: columnText(stmt, 8),
                currentWork: columnText(stmt, 9),
                currentSchool: columnText(stmt, 10),
                currentPartner: columnText(stmt, 11),
                currentPartnerStatus: columnText(stmt, 12),
                isUnresolvedHandle: (columnInt(stmt, 13) ?? 0) != 0
            )
        }
        return map
    }

    private func loadAllClassicEdges(
        db: OpaquePointer,
        entityNameByID: [String: String]
    ) throws -> [ClassicEdgeRow] {
        let cols = columnNames(ofKnownTable: "edges_with_status")
        guard cols.contains("subject_entity_id"),
              cols.contains("object_entity_id"),
              cols.contains("predicate") else {
            return []
        }

        func optCol(_ name: String) -> String { cols.contains(name) ? name : "NULL" }
        let sql = """
        SELECT
            subject_entity_id,
            object_entity_id,
            \(optCol("subject_name")),
            \(optCol("object_name")),
            predicate,
            \(optCol("qualifier")),
            \(optCol("qualifier_inverse")),
            \(optCol("status")),
            \(optCol("event_date")),
            \(optCol("first_seen")),
            \(optCol("last_seen")),
            \(optCol("started_at")),
            \(optCol("ended_at")),
            \(optCol("status_reason")),
            \(optCol("seen_count")),
            \(optCol("evidence_messages")),
            \(optCol("is_stale_plan"))
        FROM edges_with_status
        ORDER BY subject_entity_id ASC, predicate ASC, object_entity_id ASC;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw LocalGraphV2Error.queryFailed("classic edges")
        }
        defer { sqlite3_finalize(stmt) }

        var rows: [ClassicEdgeRow] = []
        while try readNextRow(stmt, cancellable: true) {
            guard let subjID = columnText(stmt, 0),
                  let objID = columnText(stmt, 1),
                  let predicate = columnText(stmt, 4),
                  !predicate.isEmpty,
                  let subjNameResolved = entityNameByID[subjID],
                  let objNameResolved = entityNameByID[objID] else {
                continue
            }
            let subjName = subjNameResolved.isEmpty ? (columnText(stmt, 2) ?? subjID) : subjNameResolved
            let objName = objNameResolved.isEmpty ? (columnText(stmt, 3) ?? objID) : objNameResolved
            let qualifier = columnText(stmt, 5)
            let qualifierInverse = columnText(stmt, 6)
            let status = (columnText(stmt, 7) ?? "active").trimmingCharacters(in: .whitespacesAndNewlines)
            let eventDate = Self.cleanClassicDate(columnText(stmt, 8))
            let firstSeen = Self.cleanClassicDate(columnText(stmt, 9))
            let startedAt = Self.cleanClassicDate(columnText(stmt, 11))
            let endedAt = Self.cleanClassicDate(columnText(stmt, 12))
            let statusReason = (columnText(stmt, 13) ?? "").lowercased()
            let seenCount = columnCount(stmt, 14)
            let evidenceMessages = columnCount(stmt, 15)
            let isStalePlan = (columnInt(stmt, 16) ?? 0) != 0

            let from = Self.firstNonEmpty([firstSeen, startedAt, eventDate]) ?? ""
            let startedOn: String
            let startedOnSource: String
            if let eventDate {
                startedOn = eventDate
                startedOnSource = "stated"
            } else if let startedAt {
                startedOn = startedAt
                startedOnSource = "first_mention"
            } else if let firstSeen {
                startedOn = firstSeen
                startedOnSource = "first_mention"
            } else {
                startedOn = ""
                startedOnSource = ""
            }
            let endedBy = (status == "ended" && statusReason.contains("superseded")) ? "superseded" : ""
            let endedOn = (status == "ended" && endedBy != "superseded") ? (endedAt ?? "") : ""
            let to = endedOn

            rows.append(ClassicEdgeRow(
                s: subjID,
                o: objID,
                subject: subjName,
                object: objName,
                predicate: predicate,
                qualifier: qualifier,
                qualifierInverse: qualifierInverse,
                status: status.isEmpty ? "active" : status,
                from: from,
                to: to,
                startedOn: startedOn,
                startedOnSource: startedOnSource,
                endedOn: endedOn,
                endedBy: endedBy,
                isStalePlan: isStalePlan,
                messages: max(evidenceMessages, seenCount)
            ))
        }
        return rows
    }

    private func loadAllClassicSummaries(
        db: OpaquePointer,
        survivingIDs: Set<String>,
        ownerID: String?
    ) -> [String: [ClassicSummaryEntry]] {
        let cols = columnNames(ofKnownTable: "rel_summaries")
        let subjCol: String
        if cols.contains("subject_entity_id") {
            subjCol = "subject_entity_id"
        } else if cols.contains("entity_id") {
            subjCol = "entity_id"
        } else {
            return [:]
        }
        guard cols.contains("object_entity_id"), cols.contains("period"), cols.contains("summary") else {
            return [:]
        }
        let sourceExpr = cols.contains("source") ? "COALESCE(source, '')" : "''"
        let orderCol = cols.contains("id") ? "period DESC, id ASC" : "period DESC"
        let sql = "SELECT \(subjCol), object_entity_id, period, \(sourceExpr), summary FROM rel_summaries ORDER BY \(orderCol);"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return [:] }
        defer { sqlite3_finalize(stmt) }

        var grouped: [String: [ClassicSummaryEntry]] = [:]
        var seen: [String: Set<ClassicSummaryEntry>] = [:]
        while sqlite3_step(stmt) == SQLITE_ROW {
            guard let subj = columnText(stmt, 0),
                  let obj = columnText(stmt, 1),
                  let period = columnText(stmt, 2)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !period.isEmpty,
                  let text = columnText(stmt, 4)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !text.isEmpty else {
                continue
            }
            let source = (columnText(stmt, 3) ?? "").lowercased()
            let target: String
            if subj == obj {
                target = subj
            } else if let ownerID, subj == ownerID {
                target = obj
            } else if let ownerID, obj == ownerID {
                target = subj
            } else {
                target = survivingIDs.contains(obj) ? obj : subj
            }
            guard survivingIDs.contains(target) else { continue }
            let kind = (source == "ysum_ego" || period.count == 4) ? "year" : "month"
            let entry = ClassicSummaryEntry(period: period, kind: kind, text: text)
            if seen[target, default: []].insert(entry).inserted {
                grouped[target, default: []].append(entry)
            }
        }
        for key in grouped.keys {
            grouped[key]?.sort { lhs, rhs in
                if lhs.period != rhs.period { return lhs.period > rhs.period }
                if lhs.kind != rhs.kind { return lhs.kind > rhs.kind }
                return lhs.text < rhs.text
            }
        }
        return grouped
    }

    private static func buildClassicCardFields(
        edges: [ClassicEdgeRow],
        entityTypeByID: [String: String],
        entityNameByID: [String: String],
        cardsByID: [String: ClassicPersonCardRow],
        hiddenNames: Set<String>
    ) -> [String: [StrictJSONValue]] {
        let labelByPredicate = Dictionary(uniqueKeysWithValues: classicCardFields.map { ($0.predicate, $0.label) })
        var buckets: [String: [String: [String: ClassicCardFieldItem]]] = [:]

        func roleWord(_ code: String?) -> String {
            guard let raw = code?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else { return "" }
            return classicRoleWords[raw.lowercased()] ?? raw.replacingOccurrences(of: "_", with: " ")
        }

        func addItem(ownerID: String, label: String, otherID: String, otherName: String, edge: ClassicEdgeRow, note: String) {
            let expectedType = (label == "Where") ? "EVENT" : "PERSON"
            guard entityTypeByID[ownerID] == expectedType else { return }
            let key = otherID
            let existing = buckets[ownerID]?[label]?[key]
            let edgeHappened = (edge.status != "planned")
            let existingHappened = existing.map { $0.status != "planned" } ?? false
            let sortKey = edge.endedOn.isEmpty ? (edge.startedOn.isEmpty ? edge.from : edge.startedOn) : edge.endedOn
            let isNewer: Bool
            if let existing {
                if edgeHappened != existingHappened {
                    isNewer = edgeHappened
                } else {
                    isNewer = sortKey >= existing.lastSortKey
                }
            } else {
                isNewer = true
            }

            if isNewer {
                var item = ClassicCardFieldItem(
                    id: otherID,
                    name: otherName,
                    status: edge.status,
                    since: edge.startedOn,
                    sinceSource: edge.startedOnSource,
                    until: edge.endedOn,
                    endedBy: edge.endedBy,
                    note: note.isEmpty ? (existing?.note ?? "") : note,
                    mentions: addCounts(existing?.mentions, edge.messages),
                    lastSortKey: sortKey
                )
                if item.since.isEmpty, let existing, !existing.since.isEmpty {
                    item.since = existing.since
                    item.sinceSource = existing.sinceSource
                }
                buckets[ownerID, default: [:]][label, default: [:]][key] = item
            } else if var existing {
                existing.mentions = addCounts(existing.mentions, edge.messages)
                if existing.note.isEmpty, !note.isEmpty {
                    existing.note = note
                }
                buckets[ownerID, default: [:]][label, default: [:]][key] = existing
            }
        }

        for edge in edges {
            guard let label = labelByPredicate[edge.predicate] else { continue }
            if edge.predicate == "romantic" {
                let word = roleWord(edge.qualifier)
                addItem(ownerID: edge.s, label: "Partner", otherID: edge.o, otherName: edge.object, edge: edge, note: word)
                addItem(ownerID: edge.o, label: "Partner", otherID: edge.s, otherName: edge.subject, edge: edge, note: word)
            } else if edge.predicate == "family_of" {
                let directWord = roleWord(edge.qualifier)
                let inverseWord = roleWord(edge.qualifierInverse ?? edge.qualifier)
                addItem(ownerID: edge.o, label: "Family", otherID: edge.s, otherName: edge.subject, edge: edge, note: directWord)
                addItem(ownerID: edge.s, label: "Family", otherID: edge.o, otherName: edge.object, edge: edge, note: inverseWord)
            } else {
                addItem(ownerID: edge.s, label: label, otherID: edge.o, otherName: edge.object, edge: edge, note: roleWord(edge.qualifier))
            }
        }

        // Fallback to person_cards scalar summary fields if no edge produced that card field.
        for (eid, card) in cardsByID where entityTypeByID[eid] == "PERSON" {
            let fallbacks: [(label: String, value: String?, note: String?)] = [
                // A card is written before somebody is hidden, so it may still name them.
                ("Partner", card.currentPartner.flatMap { hiddenNames.contains(nameKey($0)) ? nil : $0 }, card.currentPartnerStatus),
                ("Lives in", card.currentCity, nil),
                ("Works at", card.currentWork, nil),
                ("Studied at", card.currentSchool, nil),
            ]
            for fb in fallbacks {
                guard let val = fb.value?.trimmingCharacters(in: .whitespacesAndNewlines), !val.isEmpty else { continue }
                if buckets[eid]?[fb.label]?.isEmpty ?? true {
                    let item = ClassicCardFieldItem(
                        id: nil,
                        name: val,
                        status: "active",
                        since: "",
                        sinceSource: "",
                        until: "",
                        endedBy: "",
                        note: roleWord(fb.note),
                        mentions: 1,
                        lastSortKey: ""
                    )
                    buckets[eid, default: [:]][fb.label, default: [:]]["scalar:\(val.lowercased())"] = item
                }
            }
        }

        let statusRank: [String: Int] = ["active": 0, "planned": 1, "ended": 2]
        var result: [String: [StrictJSONValue]] = [:]
        for (eid, labelMap) in buckets {
            var fieldJSON: [StrictJSONValue] = []
            for (label, _) in classicCardFields {
                guard let itemsMap = labelMap[label], !itemsMap.isEmpty else { continue }
                let sortedItems = itemsMap.values.sorted { lhs, rhs in
                    let lr = statusRank[lhs.status] ?? 3
                    let rr = statusRank[rhs.status] ?? 3
                    if lr != rr { return lr < rr }
                    if lhs.mentions != rhs.mentions { return lhs.mentions > rhs.mentions }
                    return lhs.name.lowercased() < rhs.name.lowercased()
                }
                let encodedItems: [StrictJSONValue] = sortedItems.map { item in
                    var obj: [String: StrictJSONValue] = [
                        "name": .string(item.name),
                        "status": .string(item.status),
                        "mentions": .int(Int64(item.mentions)),
                    ]
                    if let itemID = item.id {
                        obj["id"] = .string(itemID)
                    }
                    if !item.since.isEmpty {
                        obj["since"] = .string(item.since)
                        if !item.sinceSource.isEmpty {
                            obj["since_source"] = .string(item.sinceSource)
                        }
                    }
                    if !item.until.isEmpty {
                        obj["until"] = .string(item.until)
                    }
                    if !item.endedBy.isEmpty {
                        obj["ended_by"] = .string(item.endedBy)
                    }
                    if !item.note.isEmpty {
                        obj["note"] = .string(item.note)
                    }
                    return .object(obj)
                }
                fieldJSON.append(.object([
                    "label": .string(label),
                    "items": .array(encodedItems),
                ]))
            }
            if !fieldJSON.isEmpty {
                result[eid] = fieldJSON
            }
        }
        return result
    }

    private static func computeClassicPageRank(
        entityIDs: [String],
        edges: [ClassicEdgeRow],
        ownerID: String?,
        damping: Double = 0.85,
        iterations: Int = 40
    ) -> [String: Double] {
        guard !entityIDs.isEmpty else { return [:] }
        let n = entityIDs.count
        var indexByID: [String: Int] = [:]
        indexByID.reserveCapacity(n)
        for (idx, eid) in entityIDs.enumerated() {
            indexByID[eid] = idx
        }

        var adj = Array(repeating: [(to: Int, weight: Double)](), count: n)
        var outWeight = Array(repeating: 0.0, count: n)
        for edge in edges where edge.s != edge.o {
            guard let u = indexByID[edge.s], let v = indexByID[edge.o] else { continue }
            let w = 1.0 + log1p(Double(max(0, edge.messages)))
            adj[u].append((v, w))
            adj[v].append((u, w))
            outWeight[u] += w
            outWeight[v] += w
        }

        let ownerIndex = ownerID.flatMap { indexByID[$0] }
        let uniform = 1.0 / Double(n)
        var rank = Array(repeating: uniform, count: n)
        if let ownerIndex {
            rank = Array(repeating: 0.0, count: n)
            rank[ownerIndex] = 1.0
        }

        for _ in 0..<iterations {
            var next = Array(repeating: 0.0, count: n)
            var danglingMass = 0.0
            for i in 0..<n {
                if outWeight[i] <= 0.0 {
                    danglingMass += rank[i]
                } else {
                    let share = damping * rank[i] / outWeight[i]
                    for (neighbor, weight) in adj[i] {
                        next[neighbor] += share * weight
                    }
                }
            }
            let teleport = (1.0 - damping) + damping * danglingMass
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
        for (idx, eid) in entityIDs.enumerated() {
            out[eid] = rank[idx].isFinite ? rank[idx] : 0.0
        }
        return out
    }

    private static func cleanClassicDate(_ raw: String?) -> String? {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty,
              !trimmed.hasPrefix("2000-01-01") else {
            return nil
        }
        return trimmed
    }

    private static func firstNonEmpty(_ values: [String?]) -> String? {
        for value in values {
            if let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty {
                return trimmed
            }
        }
        return nil
    }

    private static func splitClassicEntityNote(_ note: String?) -> (short: String?, long: String?) {
        guard let note else { return (nil, nil) }
        let lines = note
            .split(separator: "\n", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !lines.isEmpty else { return (nil, nil) }
        let nonFooter = lines.filter { line in
            !classicNoteFooterPrefixes.contains(where: { line.hasPrefix($0) })
        }
        guard let first = nonFooter.first else { return (nil, nil) }
        let rest = nonFooter.dropFirst().joined(separator: "\n")
        return (first, rest.isEmpty ? nil : rest)
    }
}
