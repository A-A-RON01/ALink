"""OmniLink interface translations.

    from omnilink.i18n import init_language, t
    init_language("en")
    t("gui.title")            # -> "OmniLink - Unified Device Console"

Languages are chosen by --lang, OMNILINK_LANG, ~/.omnilink/settings.json or the
system locale, in that order. Bundled catalogs: zh_CN, en, ja.
"""

from .core import (
    available_languages, detect_language, get_language, init_language, load_settings, normalize,
    save_language, set_language, t, update_settings,
)

__all__ = [
    "available_languages", "detect_language", "get_language", "init_language", "load_settings",
    "normalize", "save_language", "set_language", "t", "update_settings",
]
