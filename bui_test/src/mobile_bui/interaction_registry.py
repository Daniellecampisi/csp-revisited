from __future__ import annotations

from .models import ActionSupport


INTERACTIONS = {
    "Open link in new tab": {
        "source_type": "mouse",
        "support": ActionSupport.IMPLEMENTED.value,
        "android_mapping": "android_chrome_native_long_press_open_in_new_tab",
        "preconditions": ["visible enabled anchor", "exact native menu label", "CHROMIUM context"],
    },
    "Left click": {
        "source_type": "click",
        "support": ActionSupport.IMPLEMENTED.value,
        "android_mapping": "web_element_tap",
        "preconditions": ["visible enabled target", "CHROMIUM context"],
    },
    "Middle click": {
        "source_type": "click",
        "support": ActionSupport.CANDIDATE_EQUIVALENT_NEEDS_VALIDATION.value,
        "android_mapping": None,
        "preconditions": ["No silent equivalence to Android new-tab menu"],
    },
}
