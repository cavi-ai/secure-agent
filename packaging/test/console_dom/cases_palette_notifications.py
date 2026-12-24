"""Command palette, notification popover, and sidebar live agents DOM probe."""
from case_support import html, json, re
from case_types import Case


def run_palette_notifications(page):
    dom = page.dom('?palettenotify', served=True, window_size=(1280, 800),
                   fixture={'script': 'cases_palette_notifications.js'})
    receipt = re.search(r'data-palette-notify="([^"]+)"', dom)
    state = json.loads(html.unescape(receipt.group(1))) if receipt else {}
    page.check('Command palette opens, filters, navigates, and restores focus',
               state.get('paletteOk') is True, str(state))
    page.check('Notification popover opens without role=menu, logs toasts, marks read, and clears',
               state.get('notifyOk') is True, str(state))
    page.check('Sidebar live agents renders clickable rows and navigates via goto-session',
               state.get('sidebarOk') is True, str(state))


CASES = (Case('palette_notifications', run_palette_notifications),)
