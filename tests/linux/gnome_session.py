"""Real headless GNOME Shell sessions for the private fixtures, with this project's extension at /extension.

`GnomeSession` has a login1 and a GDM of its own, without which GNOME has no lock screen. They are
stand-ins, but the lock is GNOME's: its Shell turns extensions off and tells login1 (`LockedHint`).
Run as a program this is that stand-in, or with `own TEXT` a program which copies.
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

UUID = "our-clipboard@daropotter"
SESSION = "/org/freedesktop/login1/session/c1"
WAIT = 20


def shell_command():
    return ["gnome-shell", "--wayland", "--no-x11", "--headless", "--virtual-monitor", "1280x720"]


def shell_environment(base, runtime):
    env = dict(base, XDG_RUNTIME_DIR=str(runtime), XDG_SESSION_TYPE="wayland", XDG_CURRENT_DESKTOP="GNOME",
               LIBGL_ALWAYS_SOFTWARE="1", LANG="C.UTF-8")
    for variable in ("DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET"):
        env.pop(variable, None)
    return env


def install(env):
    """What the user does once, by hand. It needs the session bus."""
    target = Path(env["HOME"]) / ".local/share/gnome-shell/extensions" / UUID
    shutil.copytree("/extension", target, dirs_exist_ok=True)
    enable(env)


def enable(env, enabled=True):
    subprocess.run(["gsettings", "set", "org.gnome.shell", "enabled-extensions", f"['{UUID}']" if enabled else "[]"],
                   env=env, check=True, timeout=10)


def call(env, name, path, method, *arguments):
    """None if the call fails."""
    result = subprocess.run(["gdbus", "call", "--session", "--dest", name, "--object-path", path, "--method", method,
                             *arguments], env=env, capture_output=True, text=True, timeout=10)
    return result.stdout.strip() if result.returncode == 0 else None


def extension_answers(env):
    return call(env, "org.gnome.Shell", "/org/gnome/Shell/Extensions/OurClipboard",
                "org.gnome.Shell.Extensions.OurClipboard1.Version") is not None


def started(log):
    """The Shell exports its extension early in its start, and can then be busy for longer than a client waits."""
    return "GNOME Shell started at" in Path(log).read_text(errors="replace")


def wait(check, what):
    end = time.monotonic() + WAIT
    while not check():
        assert time.monotonic() < end, "GNOME fixture: timed out waiting for " + what
        time.sleep(0.05)


class GnomeSession:
    """One logged-in user as far as the client can tell: own home, buses, credential store and Shell."""
    def __init__(self, directory, spawn, base):
        directory.mkdir(mode=0o700)
        runtime = directory / "runtime"
        runtime.mkdir(mode=0o700)
        home = directory / "home"
        home.mkdir()
        self.env = dict(shell_environment(base, runtime), HOME=str(home), XDG_SESSION_ID="c1")
        for name, variable in (("bus", "DBUS_SESSION_BUS_ADDRESS"), ("system-bus", "DBUS_SYSTEM_BUS_ADDRESS")):
            self.env[variable] = f"unix:path={runtime / name}"
        for name in ("bus", "system-bus"):
            spawn(["dbus-daemon", "--session", "--nofork", f"--address=unix:path={runtime / name}"], env=self.env)
            wait((runtime / name).is_socket, name)
        ready = directory / "login.ready"
        self.log = directory.with_suffix(".shell.log")
        spawn([sys.executable, __file__, "login", str(ready)], env=self.env, log=directory.with_suffix(".login.log"))
        wait(ready.exists, "login1")
        install(self.env)
        self.start_shell = lambda: spawn(shell_command(), env=shell_environment(self.env, runtime), log=self.log)
        self.shell = self.start_shell()
        wait(lambda: started(self.log), "the Shell")
        wait(lambda: extension_answers(self.env), "the extension")
        self.env["WAYLAND_DISPLAY"] = next(p.name for p in runtime.glob("wayland-*") if p.is_socket())

    def enable(self, enabled=True):
        enable(self.env, enabled)
        wait(lambda: extension_answers(self.env) == enabled, "the extension to change")

    def _screen(self, method, *arguments):
        reply = call(self.env, "org.gnome.Shell.ScreenShield", "/org/gnome/ScreenSaver",
                     "org.gnome.ScreenSaver." + method, *arguments)
        assert reply is not None, "GNOME fixture: no lock screen"
        return reply

    def lock(self):
        """As Super+L does. Nothing here turns the extension off."""
        self._screen("Lock")
        wait(lambda: self._screen("GetActive") == "(true,)", "the lock screen")
        assert not extension_answers(self.env), "GNOME kept the extension on its lock screen"

    def unlock(self):
        """Without a password, as `loginctl unlock-session` does."""
        self._screen("SetActive", "false")
        wait(lambda: self._screen("GetActive") == "(false,)", "the unlocked screen")


def login(ready):
    """What GNOME Shell needs of login1 and GDM for its lock screen, and the client of login1."""
    from gi.repository import Gio, GLib
    interfaces = Gio.DBusNodeInfo.new_for_xml("""<node>
      <interface name="org.gnome.DisplayManager.Manager"><property name="Version" type="s" access="read"/></interface>
      <interface name="org.freedesktop.login1.Manager">
        <method name="GetSession"><arg type="s" direction="in"/><arg type="o" direction="out"/></method>
        <method name="GetSessionByPID"><arg type="u" direction="in"/><arg type="o" direction="out"/></method>
        <method name="ListSessions"><arg type="a(susso)" direction="out"/></method>
        <signal name="PrepareForSleep"><arg type="b"/></signal>
        <property name="PreparingForSleep" type="b" access="read"/>
      </interface>
      <interface name="org.freedesktop.login1.Session">
        <method name="SetLockedHint"><arg type="b" direction="in"/></method>
        <signal name="Lock"/><signal name="Unlock"/>
        <property name="Id" type="s" access="read"/><property name="User" type="(uo)" access="read"/>
        <property name="Type" type="s" access="read"/><property name="Class" type="s" access="read"/>
        <property name="State" type="s" access="read"/><property name="Active" type="b" access="read"/>
        <property name="Remote" type="b" access="read"/><property name="LockedHint" type="b" access="read"/>
      </interface></node>""").interfaces
    values = {
        "Version": GLib.Variant("s", "46.0"), "PreparingForSleep": GLib.Variant("b", False),
        "Id": GLib.Variant("s", "c1"), "User": GLib.Variant("(uo)", (os.getuid(), "/org/freedesktop/login1/user/self")),
        "Type": GLib.Variant("s", "wayland"), "Class": GLib.Variant("s", "user"), "State": GLib.Variant("s", "active"),
        "Active": GLib.Variant("b", True), "Remote": GLib.Variant("b", False), "LockedHint": GLib.Variant("b", False),
    }

    def called(_connection, _sender, _path, _interface, method, arguments, invocation):
        if method == "GetSession":
            invocation.return_value(GLib.Variant("(o)", (SESSION,)))
        elif method == "ListSessions":
            invocation.return_value(GLib.Variant("(a(susso))", ([("c1", os.getuid(), "tester", "seat0", SESSION)],)))
        elif method == "SetLockedHint":
            values["LockedHint"] = arguments.get_child_value(0)
            print("LockedHint", arguments.unpack()[0], flush=True)
            invocation.return_value(None)
        else:
            # The Shell of a real session is a user service, too.
            invocation.return_dbus_error("org.freedesktop.login1.NoSessionForPID", "No session for this PID")

    bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
    for path, interface in (("/org/gnome/DisplayManager/Manager", 0), ("/org/freedesktop/login1", 1), (SESSION, 2)):
        bus.register_object(path, interfaces[interface], called, lambda *a: values[a[4]], None)
    names = ["org.gnome.DisplayManager", "org.freedesktop.login1"]

    def owned(_connection, name):
        names.remove(name)
        if not names:
            Path(ready).touch()
    for name in list(names):
        Gio.bus_own_name_on_connection(bus, name, Gio.BusNameOwnerFlags.NONE, owned, None)
    GLib.MainLoop().run()


def own(text):
    """Copy like a program of its own, until it is killed. No Wayland client can do so without focus,
    but Mutter lets a remote desktop own the clipboard."""
    from gi.repository import Gio, GLib
    bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    name = "org.gnome.Mutter.RemoteDesktop"

    def ask(path, interface, method, arguments=None):
        return bus.call_sync(name, path, interface, method, arguments, None, Gio.DBusCallFlags.NONE, -1, None)
    session = ask("/org/gnome/Mutter/RemoteDesktop", name, "CreateSession").unpack()[0]

    def transfer(_connection, _sender, _path, _interface, _signal, arguments):
        serial = arguments.unpack()[1]
        reply, descriptors = bus.call_with_unix_fd_list_sync(
            name, session, name + ".Session", "SelectionWrite", GLib.Variant("(u)", (serial,)), None,
            Gio.DBusCallFlags.NONE, -1, None, None)
        with os.fdopen(descriptors.get(reply.unpack()[0]), "wb") as output:
            output.write(text.encode())
        ask(session, name + ".Session", "SelectionWriteDone", GLib.Variant("(ub)", (serial, True)))
    bus.signal_subscribe(name, name + ".Session", "SelectionTransfer", session, None, Gio.DBusSignalFlags.NONE, transfer)
    ask(session, name + ".Session", "Start")
    ask(session, name + ".Session", "EnableClipboard",
        GLib.Variant("(a{sv})", ({"mime-types": GLib.Variant("as", ["text/plain;charset=utf-8"])},)))
    GLib.MainLoop().run()


if __name__ == "__main__":
    {"login": login, "own": own}[sys.argv[1]](sys.argv[2])
