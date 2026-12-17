// The Wayland application of the desktop e2e suite, for gjs and GTK 4, which
// GNOME Shell brings along. It fills the screen below the panel with a red and
// a green field and, under them, an editor, and prints a line for everything
// that reaches it:
//
//   shown
//   button 1 down 320 120
//   active
//   text "Hallo"
//
// shown comes when the window is on the screen, and active when it has the
// keyboard. GNOME does not give a window the keyboard before somebody clicks
// it. The positions are those in the window, and a text line holds the whole
// text of the editor as a JSON string. Copying and pasting are the editor's
// own, with Control+C and Control+V.
import Gdk from 'gi://Gdk?version=4.0';
import Gio from 'gi://Gio';
import Gtk from 'gi://Gtk?version=4.0';

const fieldHeight = 200;

function field(name) {
    const box = new Gtk.Box({hexpand: true, height_request: fieldHeight});
    box.add_css_class(name);
    return box;
}

const app = new Gtk.Application({
    application_id: 'com.plexsphere.e2e.Window',
    flags: Gio.ApplicationFlags.NON_UNIQUE,
});

app.connect('activate', () => {
    const style = new Gtk.CssProvider();
    style.load_from_string(`
        .red { background: #ff0000; }
        .green { background: #00ff00; }
        textview, textview text { background: #ffffff; color: #000000; }
    `);
    Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), style,
        Gtk.STYLE_PROVIDER_PRIORITY_USER);
    // A blinking caret would change the picture while nothing happens.
    Gtk.Settings.get_default().gtk_cursor_blink = false;

    const fields = new Gtk.Box();
    fields.append(field('red'));
    fields.append(field('green'));
    const editor = new Gtk.TextView({vexpand: true});
    editor.buffer.connect('changed', buffer => print(`text ${JSON.stringify(buffer.text)}`));
    const layout = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL});
    layout.append(fields);
    layout.append(editor);

    const window = new Gtk.ApplicationWindow({application: app, child: layout, decorated: false});
    const clicks = new Gtk.GestureClick({button: 0, propagation_phase: Gtk.PropagationPhase.CAPTURE});
    const position = (x, y) => `${Math.round(x)} ${Math.round(y)}`;
    clicks.connect('pressed', (gesture, _presses, x, y) =>
        print(`button ${gesture.get_current_button()} down ${position(x, y)}`));
    window.add_controller(clicks);
    const wheel = new Gtk.EventControllerScroll({
        flags: Gtk.EventControllerScrollFlags.BOTH_AXES,
        propagation_phase: Gtk.PropagationPhase.CAPTURE,
    });
    wheel.connect('scroll', (_controller, dx, dy) => {
        print(`scroll ${dx} ${dy}`);
        return false;
    });
    window.add_controller(wheel);
    window.connect('map', () => print('shown'));
    window.connect('notify::is-active', () => {
        if (window.is_active)
            print('active');
    });
    window.maximize();
    window.present();
    editor.grab_focus();
});

app.run([]);
