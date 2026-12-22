"""Five-section navigation: owning section lit for every route, at desktop and phone widths."""
from case_support import html, json, re
from case_types import Case


def run_nav_ia(page):
    for width in (390, 900, 1440):
        served = width >= 900
        query = f'?navia&navwidth={width}' + ('&navchild' if served else '')
        dom = page.dom(query, served=served, window_size=(width if served else 1440, 900),
                       fixture={'script': 'cases_nav_ia.js'})
        receipt = re.search(r'data-nav-ia="([^"]+)"', dom)
        state = json.loads(html.unescape(receipt.group(1))) if receipt else {}
        page.check(f'Nav IA ({width}px): actual viewport', state.get('viewport') == width, str(state))
        for name in ('sections', 'lit', 'navFits'):
            page.check(f'Nav IA ({width}px): {name}', state.get(name) is True, str(state))


CASES = (Case('nav_ia', run_nav_ia),)
