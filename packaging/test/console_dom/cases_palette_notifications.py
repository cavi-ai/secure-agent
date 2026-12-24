"""Command palette, notification popover, and sidebar live agents DOM probe."""
from case_support import html, json, re
from case_types import Case


def palette_state(page, query, size):
    dom = page.dom(query, served=True, window_size=size,
                   fixture={'script': 'cases_palette_notifications.js'})
    receipt = re.search(r'data-palette-notify="([^"]+)"', dom)
    return json.loads(html.unescape(receipt.group(1))) if receipt else {}


def run_palette_notifications(page):
    state = palette_state(page, '?palettenotify', (1280, 800))
    for key, behavior in (
        ('paletteOk', 'Command palette opens, filters, and restores focus'),
        ('subviewOk', 'Palette navigation resumes the last Sessions subview'),
        ('notifyOk', 'Notification popover logs toasts, exposes unread state, marks read, and clears'),
        ('sidebarOk', 'Sidebar live agents renders bounded session rows and status'),
        ('sidebarFocusOk', 'Session stream updates preserve sidebar keyboard focus'),
        ('recoveryOk', 'Access expiry closes the palette and focuses Reconnect'),
    ):
        page.check(behavior, state.get(key) is True, str(state))

    phone = palette_state(page, '?palettephone', (500, 800))
    page.check('The palette opens from a visible touch target on a phone viewport',
               phone.get('phoneOk') is True, str(phone))


CASES = (Case('palette_notifications', run_palette_notifications),)
