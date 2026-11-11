from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class NativePoint:
    x: int
    y: int
    rect: dict[str, float]


def viewport_element_center(driver, element) -> NativePoint:
    """Translate a CHROMIUM element to native screen coordinates.

    This Appium extension must only be called while CHROMIUM is active.
    """
    current = getattr(driver, "current_context", None)
    if not current or not str(current).startswith("CHROMIUM"):
        raise RuntimeError(f"viewportElementRect requires CHROMIUM context, got {current!r}")
    rect = driver.execute_script("mobile: viewportElementRect", {"elementId": element.id})
    required = {"x", "y", "width", "height"}
    if not isinstance(rect, dict) or not required.issubset(rect):
        raise RuntimeError(f"Invalid viewportElementRect response: {rect!r}")
    return NativePoint(
        x=int(float(rect["x"]) + float(rect["width"]) / 2),
        y=int(float(rect["y"]) + float(rect["height"]) / 2),
        rect={key: float(rect[key]) for key in required},
    )
