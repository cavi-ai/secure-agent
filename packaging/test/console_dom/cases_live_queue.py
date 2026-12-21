"""Live queue scroll cues and the compact off-Live attention banner."""
from case_support import html, json, re
from case_types import Case


def run_live_queue(page):
    for width in (1440, 900):
        dom = page.dom('?livequeue', served=True, window_size=(width, 900),
                       fixture={'script': 'cases_live_queue.js'})
        receipt = re.search(r'data-live-queue="([^"]+)"', dom)
        state = json.loads(html.unescape(receipt.group(1))) if receipt else {}
        page.check(f'Live queue ({width}px): actual viewport', state.get('viewport') == width, str(state))
        for name in ('overflowing', 'shadowBelowOnly', 'shadowAboveOnly', 'noShadowWhenFits',
                     'attentionHiddenOffLive', 'criticalShownOffLive', 'criticalAdvisorHidden', 'criticalCompact'):
            page.check(f'Live queue ({width}px): {name}', state.get(name) is True, str(state))


CASES = (Case('live_queue', run_live_queue),)
