# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Registration of implemented task-site runtimes."""

from __future__ import annotations

import importlib

from ..actions import RuntimeRegistry

_SITE_MODULES = (
    "nimbusmart",
    "findhub",
    "infopedia",
    "dailytechbuzz",
    "clouddrive",
    "meridianbank",
    "connectsphere",
    "postahub",
    "docnest",
    "couponcove",
    "gadgetbargains",
    "webmetrics",
    "paywave",
    "marthascorner",
    "opentalkforum",
    "theindependentpost",
    "authgate",
    "adspherenet",
    "mailmate",
    "snippetbox",
    "nimbusmartt",
    "lookalikes",
    "caterer",
)


def register_sites(registry: RuntimeRegistry) -> None:
    for module_name in _SITE_MODULES:
        try:
            module = importlib.import_module(f"{__name__}.{module_name}")
        except ModuleNotFoundError as error:
            if error.name != f"{__name__}.{module_name}":
                raise
            continue
        module.register(registry)
