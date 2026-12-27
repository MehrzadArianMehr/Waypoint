import CryptoKit
import Foundation

/// What lets the whole-Mac tunnel start without a password every time.
///
/// macOS only lets an administrator open a tunnel. The first time, Waypoint
/// asks for the password once and installs three things that only the system
/// can change: a copy of the engine, the script below, and a rule that allows
/// this account to run that one script. The password is needed again only when
/// an update changes the engine or the script.
///
/// Any program of the same account can run the script too, so it trusts
/// nothing it is given: it runs only its own copy of the engine, and the
/// engine runs in a sandbox where it can write to its own folder only and
/// can't open private files, whatever its configuration says.
public struct Helper: Sendable {
    static let folder = "/Library/PrivilegedHelperTools/com.mehrzadarianmehr.waypoint"
    static let data = "/Library/Application Support/Waypoint"
    static var script: String { folder + "/run" }

    let engine: URL
    let lists: URL?

    /// Changes whenever the installed copy has to.
    func fingerprint() throws -> String {
        var hash = SHA256()
        hash.update(data: Data(Self.run.utf8))
        hash.update(data: Data(Self.install.utf8))
        for file in files { hash.update(data: Data(SHA256.hash(data: try Data(contentsOf: file, options: .mappedIfSafe)))) }
        return hash.finalize().hex
    }

    private var files: [URL] { [engine] + (lists.map { folder in Config.iranRuleSets.map { folder.appending(path: $0 + ".srs") } } ?? []) }

    public static var isInstalled: Bool { FileManager.default.fileExists(atPath: script) }

    /// Installed, up to date, and allowed for this account.
    func isReady() async -> Bool {
        guard let wanted = try? fingerprint(), let found = try? String(contentsOfFile: Self.folder + "/version", encoding: .utf8),
              found.trimmingCharacters(in: .whitespacesAndNewlines) == wanted else { return false }
        // Only asks what is allowed. Runs nothing.
        return await Command.run("/usr/bin/sudo", ["-n", "-l", Self.script], timeout: 10).status == 0
    }

    func prepare() async throws {
        if await isReady() { return }
        var arguments = [Self.folder, "\(getuid())", try fingerprint(), Self.run]
        for file in files { arguments += [file.path, SHA256.hash(data: try Data(contentsOf: file)).hex] }
        try await Self.asAdministrator(Self.install, arguments, why: "Waypoint needs your password once, to route every app on this Mac through the VPN. It won't ask each time you connect.")
        guard await isReady() else { throw EngineError.failed("Waypoint couldn't set up its permission to route every app. Try again, or choose another coverage in Settings.") }
    }

    public static func remove() async throws {
        try await asAdministrator(uninstall, [folder, data], why: "Waypoint needs your password to remove its permission.")
    }

    // MARK: - Installing

    /// Every file is copied into a new folder only the system can write to,
    /// checked there, and only then put in place.
    static let install = #"""
    set -eu
    umask 022
    folder=$1 user=$2 version=$3 script=$4
    shift 4
    case "$user" in ''|*[!0-9]*) exit 1 ;; esac
    parent=$(/usr/bin/dirname "$folder")
    /bin/mkdir -p "$parent"
    [ ! -L "$parent" ] || exit 1
    [ "$(/usr/bin/stat -f %u "$parent")" = 0 ] || exit 1
    new=$(/usr/bin/mktemp -d "$parent/.waypoint.XXXXXX")
    rule=
    trap '/bin/rm -rf "$new"; [ -z "$rule" ] || /bin/rm -f "$rule"' EXIT
    while [ $# -gt 1 ]; do
      name=${1##*/}
      case "$name" in *.srs) mode=644 ;; *) name=sing-box mode=755 ;; esac
      /usr/bin/install -m "$mode" "$1" "$new/$name"
      [ "$(/usr/bin/shasum -a 256 "$new/$name" | /usr/bin/cut -d ' ' -f 1)" = "$2" ] || { echo "The engine's files changed while installing." >&2; exit 1; }
      shift 2
    done
    printf '%s\n' "$script" > "$new/run"
    /bin/chmod 755 "$new" "$new/run"
    printf '%s\n' "$version" > "$new/version"
    /usr/sbin/chown -R root:wheel "$new"
    /bin/mkdir -p /etc/sudoers.d
    rule=$(/usr/bin/mktemp /etc/sudoers.d/.waypoint.XXXXXX)
    printf '#%s ALL=(root) NOPASSWD: %s/run\n' "$user" "$folder" > "$rule"
    /bin/chmod 440 "$rule"
    /usr/sbin/visudo -cf "$rule" > /dev/null
    /bin/rm -rf "$folder"
    /bin/mv "$new" "$folder"
    /bin/mv -f "$rule" "/etc/sudoers.d/waypoint-$user"
    rule=
    """#

    static let uninstall = #"""
    /bin/rm -f /etc/sudoers.d/waypoint-*
    /bin/rm -rf "$1" "$2"
    """#

    private static func quoted(_ text: String) -> String { "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'" }

    private static func asAdministrator(_ script: String, _ arguments: [String], why: String) async throws {
        let command = "\(Engine.cleanShell.joined(separator: " ")) \(quoted(script)) waypoint \(arguments.map(quoted).joined(separator: " "))"
        let result = await Command.run("/usr/bin/osascript", [
            "-e", "on run arguments",
            "-e", "do shell script (item 1 of arguments) with prompt (item 2 of arguments) with administrator privileges",
            "-e", "end run", command, why,
        ], timeout: 300, environment: ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"])
        guard result.status == 0 else {
            throw result.output.contains("-128") || result.status == 15 ? EngineError.cancelled : EngineError.failed(result.output.trimmingCharacters(in: .whitespacesAndNewlines))
        }
    }

    // MARK: - Running

    /// What the engine may touch. Later rules win. Its configuration comes
    /// from the user's account, so without this it could be told to overwrite
    /// or read any file on the Mac.
    static let sandbox = """
    (version 1)
    (allow default)
    (deny file-write*)
    (allow file-write* (subpath (param "DATA")) (literal "/dev/null") (literal "/dev/dtracehelper"))
    (deny file-read* (subpath "/Users") (subpath "/Volumes") (subpath "/private/var/root") (subpath "/private/var/db/dslocal") (subpath "/private/var/db/sudo") (subpath "/private/etc/sudoers.d") (literal "/private/etc/sudoers") (literal "/private/etc/master.passwd") (subpath "/private/etc/ssh") (subpath "/Library/Keychains") (subpath "/private/var/folders") (subpath "/private/tmp"))
    (allow file-read-metadata)
    (allow file-read* (subpath (param "DATA")) (subpath (param "RULES")) (literal (param "ENGINE")) (literal "/Library/Keychains/System.keychain"))
    (deny process-exec*)
    (allow process-exec* (literal (param "ENGINE")) (literal "/usr/bin/dscacheutil"))
    """

    /// Runs as root, through the rule. Its input is the configuration.
    static var run: String { #"""
    #!/bin/bash -p
    # Installed by Waypoint. Starts the VPN engine for the whole Mac.
    PATH=/usr/bin:/bin:/usr/sbin:/sbin
    export PATH
    unset BASH_ENV ENV CDPATH IFS
    set -u
    umask 077
    app=${1:-} id=${2:-}
    user=${SUDO_UID:-}
    case "$app" in ''|0*|*[!0-9]*) exit 2 ;; esac
    case "$user" in ''|*[!0-9]*) exit 2 ;; esac
    [[ "$id" =~ ^[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}$ ]] || exit 2
    tools=TOOLS
    folder=DATA
    home=$(/usr/bin/dscacheutil -q user -a uid "$user" | /usr/bin/sed -n 's/^dir: //p' | /usr/bin/head -1)
    case "$home" in /*) ;; *) exit 2 ;; esac
    stop="$home/Library/Application Support/Waypoint/stop-$id"
    proxy=0
    /usr/bin/install -d -o root -g wheel -m 755 "$folder" || exit 1
    [ ! -L "$folder" ] || exit 1
    /bin/rm -rf "$folder"/*
    ( umask 022; echo "$id running" > "$folder/status" )
    /usr/bin/head -c 20000000 > "$folder/config.json"
    for list in "$tools"/*.srs; do [ -e "$list" ] && /bin/cp "$list" "$folder/"; done
    log="$folder/engine.log"
    # Site names appear in the log, so only its own user may read it.
    : > "$log"
    /usr/sbin/chown "$user" "$log"
    tunnel=starting
    engine=(/usr/bin/sandbox-exec -D "DATA=$folder" -D "ENGINE=$tools/sing-box" -D "RULES=$home/Library/Application Support/Waypoint/rules" -p 'SANDBOX' "$tools/sing-box")

    """#.replacingOccurrences(of: "TOOLS", with: quoted(folder)).replacingOccurrences(of: "=DATA", with: "=" + quoted(data)).replacingOccurrences(of: "SANDBOX", with: sandbox) + Engine.watch }
}
