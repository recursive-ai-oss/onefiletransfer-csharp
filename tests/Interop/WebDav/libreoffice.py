#!/usr/bin/python3
"""Drives LibreOffice Writer and Calc against the share of this project, over HTTPS, on a private X display.

    /usr/bin/python3 tests/Interop/WebDav/libreoffice.py --driver <driver dll> --work <new directory> --only writer|calc|locked|refresh

<driver dll> is the built tests/Interop/WebDav assembly. Linux only; needs LibreOffice with its Python bridge (python3-uno),
Xvfb, xwininfo, ffmpeg, bwrap and libXtst.

LibreOffice opens https:// addresses with its own WebDAV client, which trusts the system's certificate file and has no
setting of its own for another. So that nothing on the machine changes, bwrap shows the throwaway certificate at that
path to the LibreOffice processes alone.

The keyboard is driven through XTEST, the way a person would use the program; the UNO bridge is only used to read what the
program shows. Each run gets homes and profiles of its own and no session bus. The request log and screenshots stay in
the work directory.

The share is on local disk, or on the storage target that OFT_TARGET names; then start a stand-in with ../target.sh and set
STORE_DLL to ../Store, built.
"""
import argparse
import base64
import ctypes
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
import zipfile
import xml.etree.ElementTree as ElementTree

import uno

CA_FILE = "/etc/ssl/certs/ca-certificates.crt"
failures = 0
processes = []
displays = []


def check(what, passed, detail=""):
    global failures
    print(("ok   " if passed else "FAIL ") + what + ("" if passed or not detail else f" : {detail}"), flush=True)
    failures += 0 if passed else 1


def wait(what, probe, seconds=30):
    end = time.monotonic() + seconds
    while True:
        try:
            value = probe()
        except Exception:  # the program may be busy or not there yet
            value = None
        if value:
            return value
        if time.monotonic() > end:
            raise TimeoutError(what)
        time.sleep(0.2)


def start(command, **options):
    process = subprocess.Popen(command, start_new_session=True, **options)
    processes.append(process)
    return process


def stop_all():
    # Each was started in a session of its own, so its group holds only what it started.
    for process in reversed(processes):
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(process.pid, sig)
                process.wait(5)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                pass
        process.wait()


class Display:
    """A private Xvfb and an XTEST keyboard on it."""

    def __init__(self, work, name):
        read, write = os.pipe()
        start(["Xvfb", "-displayfd", str(write), "-screen", "0", "1280x800x24", "-nolisten", "tcp"],
              pass_fds=[write], stderr=open(os.path.join(work, name + ".xvfb.log"), "w"))
        os.close(write)
        self.name = ":" + os.fdopen(read).readline().strip()
        self.label = os.path.join(work, name)
        displays.append(self)
        x = self.x = ctypes.CDLL("libX11.so.6")
        self.xtst = ctypes.CDLL("libXtst.so.6")
        x.XOpenDisplay.restype = ctypes.c_void_p
        x.XStringToKeysym.restype = ctypes.c_ulong
        x.XKeysymToKeycode.restype = ctypes.c_ubyte
        x.XKeysymToKeycode.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        x.XKeycodeToKeysym.restype = ctypes.c_ulong
        x.XKeycodeToKeysym.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_int]
        self.display = ctypes.c_void_p(x.XOpenDisplay(self.name.encode()))

    def windows(self):
        """The titled windows: (id, title)."""
        tree = subprocess.run(["xwininfo", "-display", self.name, "-root", "-tree"], capture_output=True, text=True, errors="replace")
        return [(int(i, 16), title) for i, title in re.findall(r'^\s+(0x[0-9a-f]+) "(.*?)": ', tree.stdout, re.M)]

    def window(self, pattern, seconds=30):
        found, title = wait(f"a window titled {pattern}",
                            lambda: next((w for w in self.windows() if re.search(pattern, w[1])), None), seconds)
        time.sleep(1)  # drawn and ready for keys
        self.focus(found)
        return title

    def focus(self, window):
        # There is no window manager to give the focus, without which Tab, Return and shortcuts are ignored.
        self.x.XRaiseWindow(self.display, ctypes.c_ulong(window))
        self.x.XSetInputFocus(self.display, ctypes.c_ulong(window), ctypes.c_int(1), ctypes.c_ulong(0))
        self.x.XSync(self.display, 0)
        time.sleep(0.5)

    def focus_largest(self):
        """The document's window, whose title xwininfo does not show."""
        tree = subprocess.run(["xwininfo", "-display", self.name, "-root", "-children"], capture_output=True, text=True, errors="replace")
        sizes = re.findall(r"^\s+(0x[0-9a-f]+) .*?  (\d+)x(\d+)\+", tree.stdout, re.M)
        self.focus(int(max(sizes, key=lambda s: int(s[1]) * int(s[2]))[0], 16))

    def gone(self, pattern, seconds=30):
        wait(f"no window titled {pattern}", lambda: not any(re.search(pattern, t) for _, t in self.windows()), seconds)

    def shot(self, path):
        subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-f", "x11grab", "-video_size", "1280x800", "-i", self.name,
                        "-frames:v", "1", path], check=False)

    def _code(self, code, down):
        self.xtst.XTestFakeKeyEvent(self.display, ctypes.c_uint(code), ctypes.c_int(down), ctypes.c_ulong(0))
        self.x.XSync(self.display, 0)

    def _keycode(self, name):
        return self.x.XKeysymToKeycode(self.display, self.x.XStringToKeysym(name.encode()))

    def key(self, *names):
        """A key with its modifiers first, such as key("Control_L", "s")."""
        codes = [self._keycode(n) for n in names]
        for code in codes:
            self._code(code, 1)
        for code in reversed(codes):
            self._code(code, 0)
        time.sleep(0.3)

    def type(self, text):
        for character in text:
            point = ord(character)
            symbol = point if point < 0x100 else 0x01000000 | point
            code = self.x.XKeysymToKeycode(self.display, symbol)
            level = next((i for i in (0, 1) if code and self.x.XKeycodeToKeysym(self.display, code, i) == symbol), None)
            if level is None:
                # Not on this keyboard: lend the character to an unused key.
                code, level = 248, 0
                symbols = (ctypes.c_ulong * 2)(symbol, symbol)
                self.x.XChangeKeyboardMapping(self.display, ctypes.c_int(code), ctypes.c_int(2), symbols, ctypes.c_int(1))
                self.x.XSync(self.display, 0)
                time.sleep(0.3)
            shift = self._keycode("Shift_L")
            if level:
                self._code(shift, 1)
            self._code(code, 1)
            self._code(code, 0)
            if level:
                self._code(shift, 0)
            time.sleep(0.02)
        time.sleep(0.3)


class Office:
    """One person's LibreOffice: a display, a home, a profile and a UNO connection."""

    def __init__(self, work, name, certificate, address):
        self.display = Display(work, name)
        home = os.path.join(work, name)
        environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "DISPLAY": self.display.name, "HOME": home,
                       "SAL_USE_VCLPLUGIN": "gen", "DBUS_SESSION_BUS_ADDRESS": "disabled:"}
        for variable, folder in (("XDG_DATA_HOME", "data"), ("XDG_CONFIG_HOME", "config"),
                                 ("XDG_CACHE_HOME", "cache"), ("XDG_RUNTIME_DIR", "runtime")):
            environment[variable] = os.path.join(home, folder)
            os.makedirs(environment[variable], mode=0o700)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        start(["bwrap", "--dev-bind", "/", "/", "--ro-bind", certificate, CA_FILE, "--die-with-parent",
               "soffice", f"-env:UserInstallation=file://{home}/profile", "--norestore", "--nologo",
               f"--accept=socket,host=127.0.0.1,port={port};urp", address],
              env=environment, stdout=open(os.path.join(work, name + ".log"), "w"), stderr=subprocess.STDOUT)
        self.port = port

    def document(self, name):
        local = uno.getComponentContext()
        resolver = local.ServiceManager.createInstanceWithContext("com.sun.star.bridge.UnoUrlResolver", local)
        context = resolver.resolve(f"uno:socket,host=127.0.0.1,port={self.port};urp;StarOffice.ComponentContext")
        desktop = context.ServiceManager.createInstanceWithContext("com.sun.star.frame.Desktop", context)
        components = desktop.getComponents().createEnumeration()
        while components.hasMoreElements():
            component = components.nextElement()
            if getattr(component, "getURL", None) and component.getURL().endswith("/" + name):
                return component
        return None

    def login(self, user, password):
        self.display.window("Authentication")
        self.display.type(user)
        self.display.key("Tab")
        self.display.type(password)
        self.display.key("Return")

    def opened(self, name):
        document = wait(f"{name} to open", lambda: self.document(name), 45)
        time.sleep(2)
        self.display.focus_largest()
        return document


def shown(document):
    """The text the program shows: a Writer document's, or a Calc sheet's cells."""
    if document.supportsService("com.sun.star.text.TextDocument"):
        return document.getText().getString().replace("\r\n", "\n")
    sheet = document.getSheets().getByIndex(0)
    cursor = sheet.createCursor()
    cursor.gotoEndOfUsedArea(False)
    last = cursor.getRangeAddress()
    return "\n".join("\t".join(sheet.getCellByPosition(c, r).getString() for c in range(last.EndColumn + 1))
                     for r in range(last.EndRow + 1))


def saved(path):
    """The same from the file on the server."""
    ns = {"text": "urn:oasis:names:tc:opendocument:xmlns:text:1.0", "table": "urn:oasis:names:tc:opendocument:xmlns:table:1.0"}
    root = ElementTree.fromstring(zipfile.ZipFile(path).read("content.xml"))

    def paragraph(element):
        return "".join(element.itertext())

    if path.endswith(".odt"):
        return "\n".join(paragraph(p) for p in root.iter("{%s}p" % ns["text"]))
    rows = []
    for row in root.iter("{%s}table-row" % ns["table"]):
        rows.append("\t".join(paragraph(c) for c in row.findall("table:table-cell", ns)))
    return "\n".join(rows).rstrip("\n\t")


def write_document(path, lines):
    """A minimal OpenDocument file to start from."""
    kind = "text" if path.endswith(".odt") else "spreadsheet"
    if kind == "text":
        body = "<office:text>" + "".join(f"<text:p>{line}</text:p>" for line in lines) + "</office:text>"
    else:
        body = '<office:spreadsheet><table:table table:name="Sheet1"><table:table-column/>' + "".join(
            f'<table:table-row><table:table-cell office:value-type="string"><text:p>{line}</text:p></table:table-cell></table:table-row>'
            for line in lines) + "</table:table></office:spreadsheet>"
    names = " ".join(f'xmlns:{n}="urn:oasis:names:tc:opendocument:xmlns:{n}:1.0"' for n in ("office", "text", "table"))
    with zipfile.ZipFile(path, "w") as archive:
        media = "application/vnd.oasis.opendocument." + kind
        archive.writestr("mimetype", media)
        archive.writestr("content.xml", f'<?xml version="1.0" encoding="UTF-8"?><office:document-content {names} office:version="1.3"><office:body>{body}</office:body></office:document-content>')
        archive.writestr("META-INF/manifest.xml", '<?xml version="1.0" encoding="UTF-8"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.3">'
                         f'<manifest:file-entry manifest:full-path="/" manifest:media-type="{media}"/><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/></manifest:manifest>')


class Share:
    def __init__(self, work, driver, *options):
        self.directory = os.path.join(work, "share")
        dotnet = os.path.join(os.environ.get("DOTNET_ROOT", os.path.expanduser("~/.dotnet")), "dotnet")
        start([dotnet, driver, "--desktop", "--work", self.directory, "--minutes", "5", *options],
              stdout=open(os.path.join(work, "share.out"), "w"), stderr=subprocess.STDOUT)
        ready = os.path.join(self.directory, "share.txt")
        wait("the share", lambda: os.path.exists(ready) and "carol " in open(ready, encoding="utf-8").read(), 60)
        self.values = dict(line.split(" ", 1) for line in open(ready, encoding="utf-8").read().splitlines())
        self.values["alice"] = self.values.pop("password")
        self.dotnet = dotnet
        self.local = os.environ.get("OFT_TARGET", "local") == "local"
        self.copies = os.path.join(work, "copies")
        self.data = os.path.join(self.directory, "data", "alice")
        self.certificate = os.path.join(self.directory, "test-certificate.pem")
        self.address = f"https://localhost:{self.values['port']}/"

    def locks(self, name):
        """The lock tokens the server reports on a file."""
        context = ssl.create_default_context(cafile=self.certificate)
        context.verify_flags &= ~ssl.VERIFY_X509_STRICT
        basic = base64.b64encode(f"alice:{self.values['alice']}".encode()).decode()
        request = urllib.request.Request(
            self.address + name, method="PROPFIND", headers={"Depth": "0", "Authorization": "Basic " + basic},
            data=b'<D:propfind xmlns:D="DAV:"><D:prop><D:lockdiscovery/></D:prop></D:propfind>')
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
        with opener.open(request, timeout=20) as reply:
            return [t.text for t in ElementTree.fromstring(reply.read()).iter("{DAV:}href") if t.text.startswith("opaquelocktoken")
                    or t.text.startswith("urn:uuid")]

    def store(self, *arguments):
        return subprocess.run([self.dotnet, os.environ["STORE_DLL"], *arguments], check=True, stdout=subprocess.PIPE,
                              encoding="utf-8").stdout

    def current(self, name):
        """A file with what the share holds under the name now; none is there when it holds nothing."""
        if self.local:
            return os.path.join(self.data, name)
        copy = os.path.join(self.copies, name)
        self.store("get", "alice", name, copy)
        return copy

    def document(self, name, lines):
        """Puts a document on the share behind the server's back."""
        if self.local:
            write_document(os.path.join(self.data, name), lines)
            return
        os.makedirs(self.copies, exist_ok=True)
        staged = os.path.join(self.copies, "new-" + name)
        write_document(staged, lines)
        self.store("put", staged, "alice", name)

    def files(self):
        if self.local:
            return sorted(os.listdir(self.data))
        return sorted({line.split("/")[0] for line in self.store("ls", "alice").splitlines()})

    def mark(self, text):
        with open(os.path.join(self.directory, "steps.log"), "a", encoding="utf-8") as log:
            count = sum(1 for _ in open(os.path.join(self.directory, "requests.log"), encoding="utf-8"))
            log.write(f"{count} {text}\n")
        print(f"     -- {text} (request log line {count})", flush=True)


def matches(share, document, name, step, typed):
    try:
        # Only the file is watched until it has arrived: asking the program meanwhile can hold up its own saving.
        wait("the save", lambda: typed in saved(share.current(name)), 45)
        wait("the saved file", lambda: saved(share.current(name)) == shown(document) and not document.isModified(), 30)
        check(step + ": the file on the server is what the program shows", True)
    except TimeoutError:
        check(step + ": the file on the server is what the program shows", False,
              f"server {saved(share.current(name))!r}, shown {shown(document)!r}, modified {document.isModified()}")


def edit_and_save(share, work, extension, user):
    name = "letter" + extension
    copy = "copy" + extension
    share.document(name, ["first line", "second line"])
    share.mark("open " + name)
    office = Office(work, user, share.certificate, share.address + name)
    office.login(user, share.values[user])
    document = office.opened(name)
    check("opens " + name + " for editing", not document.isReadonly())
    check("holds a lock while " + name + " is open", bool(share.locks(name)))
    print("     files while open: " + ", ".join(share.files()))
    keys = office.display
    for number, step in enumerate(("save", "save again"), 1):
        share.mark("edit and " + step)
        keys.key("Control_L", "End")
        if extension == ".ods":
            keys.key("Down")
        else:
            keys.key("Return")
        keys.type(f"added line {number}")
        if extension == ".ods":
            keys.key("Return")
        keys.key("Control_L", "s")
        matches(share, document, name, step, f"added line {number}")

    share.mark("save as " + copy)
    keys.key("Control_L", "Shift_L", "s")
    keys.window("^Save")
    keys.key("Control_L", "a")
    keys.type(share.address + copy)
    keys.key("Return")
    wait("the copy", lambda: document.getURL().endswith("/" + copy), 45)
    keys.shot(os.path.join(work, "saved-as.png"))
    matches(share, document, copy, "save as", "added line 2")
    check("save as leaves the first file unlocked", not share.locks(name))
    check("save as locks the new file", bool(share.locks(copy)))

    share.mark("edit and save the copy")
    keys.key("Control_L", "End")
    keys.key("Down" if extension == ".ods" else "Return")
    keys.type("added to the copy")
    if extension == ".ods":
        keys.key("Return")
    keys.key("Control_L", "s")
    matches(share, document, copy, "save the copy", "added to the copy")

    share.mark("close")
    keys.key("Control_L", "w")
    wait("the document to close", lambda: office.document(copy) is None, 30)
    time.sleep(2)
    check("closing releases the lock", not share.locks(copy))
    check("no lock or temporary file is left", share.files() == sorted([name, copy]), ", ".join(share.files()))


def locked(share, work):
    name = "letter.odt"
    share.document(name, ["first line", "second line"])
    share.mark("first user opens")
    first = Office(work, "alice", share.certificate, share.address + name)
    first.login("alice", share.values["alice"])
    theirs = first.opened(name)
    token = share.locks(name)
    check("the first user holds a lock", bool(token))

    share.mark("second user opens")
    second = Office(work, "bob", share.certificate, share.address + name)
    second.login("bob", share.values["bob"])
    title = second.display.window("Document in Use", 45)
    second.display.shot(os.path.join(work, "in-use.png"))
    check("the second user is told the document is in use", True, title)
    second.display.key("Return")  # the default answer: open read-only
    mine = second.opened(name)
    second.display.shot(os.path.join(work, "read-only.png"))
    check("the second user gets it read-only", mine.isReadonly())
    check("the first user's lock is untouched", share.locks(name) == token)

    share.mark("first user saves")
    first.display.key("Control_L", "End")
    first.display.key("Return")
    first.display.type("added while another reads")
    first.display.key("Control_L", "s")
    matches(share, theirs, name, "the first user saves meanwhile", "added while another reads")

    share.mark("second user closes")
    second.display.key("Control_L", "w")
    wait("the second document to close", lambda: second.document(name) is None, 30)
    check("closing the read-only copy leaves the lock", share.locks(name) == token)
    share.mark("first user closes")
    first.display.key("Control_L", "w")
    wait("the document to close", lambda: first.document(name) is None, 30)
    time.sleep(2)
    check("closing releases the lock", not share.locks(name))
    check("no lock or temporary file is left", share.files() == [name], ", ".join(share.files()))


def refreshed(share, work):
    """The share grants locks of 40 seconds: a document left open for longer has to keep its lock."""
    name = "letter.odt"
    share.document(name, ["first line"])
    share.mark("open")
    office = Office(work, "alice", share.certificate, share.address + name)
    office.login("alice", share.values["alice"])
    document = office.opened(name)
    token = share.locks(name)
    check("holds a lock", bool(token))
    share.mark("left open")
    time.sleep(60)
    check("the same lock is held after its first timeout", share.locks(name) == token, f"{share.locks(name)} {token}")
    share.mark("save")
    office.display.key("Control_L", "End")
    office.display.key("Return")
    office.display.type("added late")
    office.display.key("Control_L", "s")
    matches(share, document, name, "save after the refresh", "added late")
    share.mark("close")
    office.display.key("Control_L", "w")
    wait("the document to close", lambda: office.document(name) is None, 30)
    time.sleep(2)
    check("closing releases the lock", not share.locks(name))


def main():
    arguments = argparse.ArgumentParser()
    arguments.add_argument("--driver", required=True)
    arguments.add_argument("--work", required=True)
    arguments.add_argument("--only", required=True, choices=["writer", "calc", "locked", "refresh"])
    options = arguments.parse_args()
    work = os.path.abspath(options.work)
    os.makedirs(work)  # must be new, so that nothing of an earlier run is taken for this one's
    version = subprocess.run(["soffice", "--version"], capture_output=True, text=True).stdout.strip()
    print(version)
    try:
        share = Share(work, os.path.abspath(options.driver), *(["--lock-seconds", "40"] if options.only == "refresh" else []))
        try:
            if options.only == "writer":
                edit_and_save(share, work, ".odt", "alice")
            elif options.only == "calc":
                edit_and_save(share, work, ".ods", "carol")
            elif options.only == "locked":
                locked(share, work)
            else:
                refreshed(share, work)
        except Exception as error:
            check("the run", False, f"{type(error).__name__}: {error}")
            for display in displays:
                display.shot(display.label + ".failed.png")
                print(f"     windows on {display.label}: {[t for _, t in display.windows()]}")
    finally:
        stop_all()
    print(f"{failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
