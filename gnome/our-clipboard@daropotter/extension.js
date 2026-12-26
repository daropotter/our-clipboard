import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Meta from 'gi://Meta';
import St from 'gi://St';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';

const INTERFACE = `<node><interface name="org.gnome.Shell.Extensions.OurClipboard1">
  <method name="Socket"><arg type="s" direction="out"/></method>
  <method name="Version"><arg type="u" direction="out"/></method>
  <method name="GetState"><arg type="t" direction="out"/><arg type="s" direction="out"/><arg type="s" direction="out"/></method>
  <method name="GetText"><arg type="s" direction="out"/><arg type="t" direction="out"/><arg type="s" direction="out"/><arg type="s" direction="out"/></method>
  <method name="SetText"><arg type="s" direction="in"/></method>
  <method name="ApplyText"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="t" direction="in"/><arg type="t" direction="out"/></method>
</interface></node>`;

const ERRORS = 'org.gnome.Shell.Extensions.OurClipboard1';
const CLIPBOARD = Meta.SelectionType.SELECTION_CLIPBOARD;
const MAX_TEXT_BYTES = 10_000_000;
// Shorter than the client's two-second D-Bus timeout, so it learns the reason.
const READ_TIMEOUT_MS = 1500;
// The order in which St.Clipboard selects a text type.
const TEXT_TYPES = ['text/plain;charset=utf-8', 'UTF8_STRING', 'text/plain', 'STRING'];

export default class OurClipboardAdapter extends Extension {
    enable() {
        this._clipboard = St.Clipboard.get_default();
        this._selection = global.display.get_selection();
        // Counts copies, and _owners every change of the native owner.
        this._revision = 0;
        this._owners = 0;
        this._generation = GLib.uuid_string_random();
        this._marker = '';
        this._ownSource = null;
        this._abandoned = null;
        this._reads = new Set();
        this._changed = this._selection.connect('owner-changed', (_selection, kind, owner) => {
            if (kind !== CLIPBOARD)
                return;
            this._owners++;
            if (!owner) {
                // The program which copied has ended. Mutter then puts the same text back
                // as an owner of its own, before anything else can run. That is no new copy:
                // nobody made one, and its age must not start again.
                const abandoned = {};
                this._abandoned = abandoned;
                Promise.resolve().then(() => {
                    if (this._abandoned === abandoned)
                        this._abandoned = null;
                });
                return;
            }
            if (this._abandoned) {
                this._abandoned = null;
                return;
            }
            this._revision++;
            if (this._applying)
                this._ownSource = owner;
            if (owner !== this._ownSource)
                this._marker = '';
        });
        this._export = Gio.DBusExportedObject.wrapJSObject(INTERFACE, this);
        this._export.export(Gio.DBus.session, '/org/gnome/Shell/Extensions/OurClipboard');
    }

    Version() { return 2; }
    Socket() {
        const display = GLib.getenv('WAYLAND_DISPLAY');
        if (!display)
            throw new Error('GNOME Wayland socket is unavailable.');
        return GLib.path_is_absolute(display) ? display
            : GLib.build_filenamev([GLib.getenv('XDG_RUNTIME_DIR'), display]);
    }
    GetState() { return [this._revision, this._marker, this._generation]; }

    GetTextAsync(_parameters, invocation) {
        const revision = this._revision;
        const owners = this._owners;
        const generation = this._generation;
        const reply = value => invocation.return_value(GLib.Variant.new_tuple([
            value,
            GLib.Variant.new_uint64(revision),
            GLib.Variant.new_string(this._marker),
            GLib.Variant.new_string(generation),
        ]));
        const offered = this._selection.get_mimetypes(CLIPBOARD);
        const mimeType = TEXT_TYPES.find(type => offered.includes(type));
        if (!mimeType) {
            reply(GLib.Variant.new_string(''));
            return;
        }

        // Unlike St.Clipboard, this transfer stops one byte over the limit and can
        // be cancelled: the owner may offer any amount of data or never finish.
        const output = Gio.MemoryOutputStream.new_resizable();
        const cancellable = new Gio.Cancellable();
        let timeout = 0;
        const settle = () => {
            if (timeout)
                GLib.source_remove(timeout);
            timeout = 0;
            this._reads.delete(abort);
        };
        const fail = (name, message) => {
            settle();
            invocation.return_dbus_error(`${ERRORS}.${name}`, message);
        };
        // Reply first: an owner that has not opened its transfer may delay the
        // cancelled callback, which then finds this read settled.
        const abort = (name, message) => {
            fail(name, message);
            cancellable.cancel();
        };
        timeout = GLib.timeout_add(GLib.PRIORITY_DEFAULT, READ_TIMEOUT_MS, () => {
            timeout = 0;
            abort('TimedOut', 'Clipboard owner did not finish the transfer.');
            return GLib.SOURCE_REMOVE;
        });
        this._reads.add(abort);
        this._selection.transfer_async(CLIPBOARD, mimeType, MAX_TEXT_BYTES + 1, output, cancellable, (selection, result) => {
            let complete = false;
            try {
                complete = selection.transfer_finish(result);
            } catch {
                // Reported below without the owner's error details.
            }
            if (!this._reads.has(abort))
                return;
            if (owners !== this._owners) {
                fail('Changed', 'Clipboard changed during read.');
                return;
            }
            if (!complete) {
                fail('Failed', 'Clipboard read failed.');
                return;
            }
            if (output.get_data_size() > MAX_TEXT_BYTES) {
                fail('TooLarge', 'Clipboard text exceeds the size limit.');
                return;
            }
            // Build the D-Bus string from the bytes, without decoding them to a JS
            // string: this keeps every character and makes GLib validate the UTF-8.
            output.write_all(new Uint8Array([0]), null);
            output.close(null);
            const bytes = output.steal_as_bytes();
            if (bytes.toArray().indexOf(0) !== bytes.get_size() - 1) {
                fail('ContainsNul', 'Clipboard text contains NUL.');
                return;
            }
            const value = GLib.Variant.new_from_bytes(new GLib.VariantType('s'), bytes, false);
            if (!value.is_normal_form()) {
                fail('InvalidUtf8', 'Clipboard text is not valid UTF-8.');
                return;
            }
            settle();
            reply(value);
        });
    }

    SetText(text) {
        if (!text || text.includes('\0') || new TextEncoder().encode(text).length > MAX_TEXT_BYTES)
            throw new Error('Invalid clipboard text (contents omitted).');
        this._clipboard.set_text(St.ClipboardType.CLIPBOARD, text);
        this._marker = '';
        this._ownSource = null;
    }

    // Replaces only the copy which the caller has seen, and returns the revision of the new one.
    ApplyTextAsync([text, marker, revision], invocation) {
        const fail = (name, message) => invocation.return_dbus_error(`${ERRORS}.${name}`, message);
        if (!text || text.includes('\0') || new TextEncoder().encode(text).length > MAX_TEXT_BYTES) {
            fail('Invalid', 'Invalid clipboard text (contents omitted).');
            return;
        }
        if (!/^[0-9a-f]{64}$/.test(marker)) {
            fail('Invalid', 'Invalid clipboard origin marker.');
            return;
        }
        if (revision !== this._revision) {
            fail('Changed', 'A newer copy has not been read yet.');
            return;
        }
        this._applying = true;
        try {
            this._clipboard.set_text(St.ClipboardType.CLIPBOARD, text);
        } finally {
            this._applying = false;
        }
        if (this._revision === revision) {
            fail('Failed', 'Clipboard write did not confirm a new owner.');
            return;
        }
        this._marker = marker;
        invocation.return_value(GLib.Variant.new('(t)', [this._revision]));
    }

    disable() {
        for (const abort of [...this._reads])
            abort('Changed', 'Clipboard adapter was disabled.');
        this._export?.unexport();
        if (this._changed)
            this._selection.disconnect(this._changed);
        this._export = null;
        this._changed = 0;
        this._marker = '';
        this._ownSource = null;
        this._abandoned = null;
        this._selection = null;
        this._clipboard = null;
    }
}
