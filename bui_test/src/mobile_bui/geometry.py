from __future__ import annotations

from dataclasses import dataclass
import re
import xml.etree.ElementTree as ET
from selenium.common.exceptions import NoSuchElementException


@dataclass(frozen=True)
class NativePoint:
    x: int
    y: int
    rect: dict[str, float]
    translation_method: str = 'appium_viewportElementRect'


def chrome_toolbar_translation(xml, geometry):
    """Narrow fallback for Chrome's Web View accessibility placeholder.

    The visible toolbar and bottom inset must agree with the JS viewport to
    within rounding. Never use the placeholder's oversized bounds as origin.
    """
    nodes = list(ET.fromstring(xml).iter())
    def bounds(resource):
        matches = [n for n in nodes if n.get('resource-id') == 'com.android.chrome:id/' + resource
                   and n.get('displayed') != 'false']
        if len(matches) != 1:
            raise RuntimeError('Unique visible Chrome ' + resource + ' required')
        values = list(map(int, re.findall(r'-?\d+', matches[0].get('bounds', ''))))
        if len(values) != 4:
            raise RuntimeError('Missing native bounds')
        return values
    if not any(n.get('content-desc') == 'Web View' for n in nodes):
        raise RuntimeError('Expected Chrome accessibility placeholder absent')
    toolbar = bounds('toolbar')
    chin = bounds('edge_to_edge_bottom_chin')
    ratio = geometry['ratio']
    if not geometry['top_level'] or abs(geometry['scale'] - 1) > .001:
        raise RuntimeError('Fallback requires an unzoomed top-level document')
    if abs(geometry['inner_width'] * ratio - (toolbar[2] - toolbar[0])) > 3:
        raise RuntimeError('Native width and JS viewport disagree')
    if abs(geometry['inner_height'] * ratio - (chin[1] - toolbar[3])) > 3:
        raise RuntimeError('Native height and JS viewport disagree')
    x = toolbar[0] + (geometry['x'] + geometry['width'] / 2) * ratio
    y = toolbar[3] + (geometry['y'] + geometry['height'] / 2) * ratio
    if not toolbar[0] < x < toolbar[2] or not toolbar[3] < y < chin[1]:
        raise RuntimeError('Target center is outside the verified native viewport')
    return NativePoint(round(x), round(y), geometry, 'verified_chrome_toolbar_and_js_viewport')


def viewport_element_center(driver, element) -> NativePoint:
    """Translate a CHROMIUM element to native screen coordinates.

    This Appium extension must only be called while CHROMIUM is active.
    """
    current = getattr(driver, "current_context", None)
    if not current or not str(current).startswith("CHROMIUM"):
        raise RuntimeError(f"viewportElementRect requires CHROMIUM context, got {current!r}")
    try:
        rect = driver.execute_script("mobile: viewportElementRect", {"elementId": element.id})
    except NoSuchElementException as error:
        if 'Could not find a native WebView element' not in str(error):
            raise
        geometry = driver.execute_script('''const r=arguments[0].getBoundingClientRect();
            return {x:r.x,y:r.y,width:r.width,height:r.height,ratio:devicePixelRatio,
                    inner_width:innerWidth,inner_height:innerHeight,
                    top_level:window===window.top,scale:visualViewport.scale};''', element)
        driver.switch_to.context('NATIVE_APP')
        try:
            xml = driver.page_source
        finally:
            driver.switch_to.context(current)
        return chrome_toolbar_translation(xml, geometry)
    required = {"x", "y", "width", "height"}
    if not isinstance(rect, dict) or not required.issubset(rect):
        raise RuntimeError(f"Invalid viewportElementRect response: {rect!r}")
    return NativePoint(
        x=int(float(rect["x"]) + float(rect["width"]) / 2),
        y=int(float(rect["y"]) + float(rect["height"]) / 2),
        rect={key: float(rect[key]) for key in required},
    )
