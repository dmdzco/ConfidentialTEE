"""The worker ignores every environment variable that switches a recipe setting (one recipe).

The closed recipe is the one place the worker's settings are stated. A THREADLINE_* variable is a second way to state one (a reasoning
effort, a profile version, a legacy switch), so the worker removes all of them but the few below, which say whose job it is. The launch policy
already forbids `env_override`, so none is set in a real worker; this is the belt over the braces: a variable left in an image layer or a debug
shell changes nothing, because each worker entry point calls `ignore_recipe_env()` before it reads a setting and the children it starts inherit
the cleaned environment. The rule is a prefix and not the recipe's own list, because the supervisor must not import the recipe
(`gen_perimeter.box`); a test holds the two together.

Only names are ever logged, never a value.
"""
from __future__ import annotations

import logging
import os
from collections.abc import MutableMapping

log = logging.getLogger("gen_perimeter.recipe_env")

KEPT = frozenset({
    "THREADLINE_OWNER_NAME", "THREADLINE_OWNER_BIRTH_YEAR", "THREADLINE_OWNER_BIRTH_MONTH", "THREADLINE_OWNER_TIME_ZONE",
    "THREADLINE_NOTE_ID_SALT",
})


def ignore_recipe_env(environ: MutableMapping[str, str] | None = None) -> list[str]:
    """Remove the forbidden variables from `environ` (the process environment by default) and return their names."""
    env = os.environ if environ is None else environ
    names = sorted(name for name in env if name.startswith("THREADLINE_") and name not in KEPT)
    for name in names:
        env.pop(name, None)
    if names:
        log.info("recipe_env_ignored names=%s", ",".join(names))
    return names
