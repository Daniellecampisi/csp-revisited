from __future__ import annotations

from .models import ActionSupport


INTERACTIONS = {
    "Open link in new tab": {
        "source_type": "mouse",
        "support": ActionSupport.IMPLEMENTED.value,
        "android_mapping": "android_chrome_native_long_press_open_in_new_tab",
        "preconditions": ["visible enabled anchor", "exact native menu label", "CHROMIUM context"],
        "unsupported_combinations": [
            {"tested_browser": "Android Chrome", "url_scheme": "blob", "reason": "Native Chrome menu omits Open in new tab for blob: links."},
        ],
    },
    "Android touch drag to address bar (exploratory)": {
        "source_type": "touch",
        "support": ActionSupport.CANDIDATE_EQUIVALENT_NEEDS_VALIDATION.value,
        "android_mapping": None,
        "preconditions": ["Separate experiment; equivalence to the published desktop drag-and-drop trigger is unvalidated"],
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
