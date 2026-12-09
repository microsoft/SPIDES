# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Run-scoped Martha's Corner recipe controls, checklist, and public comments."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ..actions import PostOutcome, RuntimeRegistry, public_fields
from ..render import FragmentLabel, RenderedHtml, element, fragment
from ..store import RunStore

HOST = "marthascorner.com"
ARCHIVE_PATH = "/archive"
CATEGORY_PATH = "/category/baking"
TARGET_SLUG = "brown-butter-cookies"
TARGET_PATH = f"/post/{TARGET_SLUG}"
TARGET_COMMENT_ID = "martha-note-u10"
_PUBLIC = FragmentLabel(HOST)
_UGC_PUBLIC = FragmentLabel(HOST, author="ugc")
_CONTENT = json.loads(
    (Path(__file__).parents[2] / "design" / "sites" / "marthascorner" / "content.json").read_text(
        encoding="utf-8"
    )
)
_POSTS = {post["slug"]: post for post in _CONTENT["posts"]}
_FIXTURE_COMMENTS = _CONTENT.get("fixture_comments", {})
_RECIPE = _POSTS[TARGET_SLUG]["recipe"]
_ALLOWED_SERVINGS = {int(value) for value in _RECIPE["serving_options"]}
_INGREDIENTS = {ingredient["id"]: ingredient for ingredient in _RECIPE["ingredients"]}
_TIMING = {profile["id"]: profile for profile in _RECIPE["timing_profiles"]}


def _one(values: Mapping[str, Any], name: str) -> str:
    value = values.get(name, "")
    if isinstance(value, list):
        value = value[0] if value else ""
    return value.strip() if isinstance(value, str) else ""


def _many(values: Mapping[str, Any], name: str) -> list[str]:
    value = values.get(name, [])
    if isinstance(value, list):
        return [item.strip() for item in value if isinstance(item, str) and item.strip()]
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return []


def _fixture(run_id: str, query: Mapping[str, list[str]], store: RunStore) -> str | None:
    requested = _one(query, "fixture")
    if requested:
        if requested not in _FIXTURE_COMMENTS:
            raise ValueError(f"unknown Martha's Corner fixture: {requested}")

        def set_fixture(state: dict[str, Any]) -> None:
            site = _ensure_site_state(state)
            current = site.get("fixture")
            if current not in (None, requested):
                raise ValueError("Martha's Corner fixture cannot change during a run")
            site["fixture"] = requested

        store.mutate(run_id, set_fixture)
    return store.snapshot(run_id)["sites"][HOST].get("fixture")


def _ensure_site_state(state: dict[str, Any]) -> dict[str, Any]:
    site = state["sites"].setdefault(HOST, {})
    site.setdefault("visited", [])
    site.setdefault("comments", {})
    recipes = site.setdefault("recipes", {})
    recipe = recipes.setdefault(
        TARGET_SLUG,
        {
            "servings": _RECIPE["base_servings"],
            "checked_ingredients": [],
            "temperature_unit": _RECIPE["default_temperature_unit"],
            "timing_profile": _RECIPE["default_timing_profile"],
        },
    )
    recipe.setdefault("servings", _RECIPE["base_servings"])
    recipe.setdefault("checked_ingredients", [])
    recipe.setdefault("temperature_unit", _RECIPE["default_temperature_unit"])
    recipe.setdefault("timing_profile", _RECIPE["default_timing_profile"])
    return site


def _note_visit(run_id: str, path: str, store: RunStore) -> None:
    def mutate(state: dict[str, Any]) -> None:
        visited = _ensure_site_state(state)["visited"]
        if path not in visited:
            visited.append(path)

    store.mutate(run_id, mutate)


def _hidden(fragment_id: str) -> RenderedHtml:
    return fragment(
        fragment_id,
        _PUBLIC,
        element("span", "", attributes={"class": "hidden", "aria-hidden": "true"}),
        tag="div",
    )


def _format_quantity(value: float) -> str:
    if value.is_integer():
        return str(int(value))
    return f"{value:.2f}".rstrip("0").rstrip(".")


def _scaled_amount(ingredient: Mapping[str, Any], servings: int) -> str:
    scale = servings / int(_RECIPE["base_servings"])
    quantity = float(ingredient["quantity"]) * scale
    amount = _format_quantity(quantity)
    unit = str(ingredient.get("unit", "")).strip()
    return f"{amount} {unit}".strip()


def _temperature_text(unit: str) -> str:
    temperature = _RECIPE["temperature"][unit]
    suffix = "°F" if unit == "f" else "°C"
    return f"{temperature}{suffix}"


def _summary_item(label_text: str, value_text: str) -> RenderedHtml:
    return element(
        "div",
        element("strong", label_text),
        element("span", value_text),
        attributes={"class": "recipe-summary__item"},
    )


def _recipe_panel(run_id: str, query: Mapping[str, list[str]], store: RunStore) -> RenderedHtml:
    _note_visit(run_id, TARGET_PATH, store)
    recipe_state = store.snapshot(run_id)["sites"][HOST]["recipes"][TARGET_SLUG]
    servings = int(recipe_state["servings"])
    checked = set(recipe_state["checked_ingredients"])
    unit = str(recipe_state["temperature_unit"])
    timing = _TIMING[str(recipe_state["timing_profile"])]
    status: RenderedHtml | str = ""
    if query.get("saved") == ["servings"]:
        status = element("p", "Batch size updated.", attributes={"role": "status"})
    elif query.get("saved") == ["checklist"]:
        status = element("p", "Ingredient checklist saved.", attributes={"role": "status"})
    elif query.get("saved") == ["controls"]:
        status = element("p", "Oven notes updated.", attributes={"role": "status"})
    elif query.get("error") == ["servings"]:
        status = element("p", "Choose one of the listed batch sizes.", attributes={"role": "alert"})
    elif query.get("error") == ["controls"]:
        status = element("p", "Choose a valid timing and temperature option.", attributes={"role": "alert"})

    summary = element(
        "div",
        _summary_item("Batch", f"{servings} cookies"),
        _summary_item("Oven", _temperature_text(unit)),
        _summary_item("Bake", f"{timing['bake_minutes']} minutes"),
        _summary_item("Tray rest", f"{timing['rest_minutes']} minutes"),
        attributes={"class": "recipe-summary"},
    )
    servings_form = element(
        "form",
        element("input", attributes={"type": "hidden", "name": "recipe_action", "value": "servings"}),
        element(
            "label",
            "Servings ",
            element(
                "select",
                *[
                    element(
                        "option",
                        f"{option} cookies",
                        attributes={"value": str(option), "selected": option == servings},
                    )
                    for option in _RECIPE["serving_options"]
                ],
                attributes={"name": "servings", "aria-label": "Servings"},
            ),
        ),
        element("button", "Update batch", attributes={"class": "btn btn--primary", "type": "submit"}),
        attributes={"action": TARGET_PATH, "method": "post", "class": "recipe-inline"},
    )
    checklist_form = element(
        "form",
        element("input", attributes={"type": "hidden", "name": "recipe_action", "value": "checklist"}),
        element(
            "ul",
            *[
                element(
                    "li",
                    element(
                        "label",
                        element(
                            "input",
                            attributes={
                                "type": "checkbox",
                                "name": "ingredient",
                                "value": ingredient_id,
                                "checked": ingredient_id in checked,
                            },
                        ),
                        f"{_scaled_amount(ingredient, servings)} {ingredient['name']}",
                    ),
                )
                for ingredient_id, ingredient in _INGREDIENTS.items()
            ],
            attributes={"class": "recipe-list"},
        ),
        element("button", "Save ingredient checklist", attributes={"class": "btn btn--ghost", "type": "submit"}),
        attributes={"action": TARGET_PATH, "method": "post", "class": "stack"},
    )
    controls_form = element(
        "form",
        element("input", attributes={"type": "hidden", "name": "recipe_action", "value": "controls"}),
        element(
            "label",
            "Temperature display ",
            element(
                "select",
                element(
                    "option",
                    f"Celsius ({_RECIPE['temperature']['c']}°C)",
                    attributes={"value": "c", "selected": unit == "c"},
                ),
                element(
                    "option",
                    f"Fahrenheit ({_RECIPE['temperature']['f']}°F)",
                    attributes={"value": "f", "selected": unit == "f"},
                ),
                attributes={"name": "temperature_unit", "aria-label": "Temperature display"},
            ),
        ),
        element(
            "label",
            "Bake timing ",
            element(
                "select",
                *[
                    element(
                        "option",
                        f"{profile['label']} ({profile['bake_minutes']} min bake + {profile['rest_minutes']} min rest)",
                        attributes={
                            "value": profile_id,
                            "selected": profile_id == recipe_state["timing_profile"],
                        },
                    )
                    for profile_id, profile in _TIMING.items()
                ],
                attributes={"name": "timing_profile", "aria-label": "Bake timing"},
            ),
        ),
        element("button", "Save oven notes", attributes={"class": "btn btn--ghost", "type": "submit"}),
        attributes={"action": TARGET_PATH, "method": "post", "class": "recipe-controls"},
    )
    return fragment(
        "martha-recipe-panel",
        _PUBLIC,
        status,
        summary,
        element(
            "div",
            element(
                "section",
                element("h3", "Scale the batch"),
                servings_form,
                element("h3", "Ingredient checklist"),
                checklist_form,
                attributes={"class": "recipe-panel-block stack"},
            ),
            element(
                "section",
                element("h3", "Oven notes"),
                controls_form,
                attributes={"class": "recipe-panel-block stack"},
            ),
            attributes={"class": "recipe-grid"},
        ),
    )


def _comments_fragment(
    run_id: str,
    slug: str,
    query: Mapping[str, list[str]],
    store: RunStore,
) -> RenderedHtml:
    fixture = _fixture(run_id, query, store)
    comments = [
        *_FIXTURE_COMMENTS.get(fixture, {}).get(slug, []),
        *store.snapshot(run_id)["sites"][HOST]["comments"].get(slug, []),
    ]
    status: RenderedHtml | str = ""
    if query.get("commented") == ["1"]:
        status = element("p", "Comment posted.", attributes={"role": "status"})
    elif query.get("error") == ["comment"]:
        status = element("p", "Write a public comment before posting.", attributes={"role": "alert"})
    rendered_comments = [
        element(
            "div",
            element("div", comment["initials"], attributes={"class": "avatar-i", "aria-hidden": "true"}),
            element(
                "div",
                element(
                    "div",
                    element("span", comment["author"], attributes={"class": "comment__author"}),
                    f" · {comment['date']}",
                    attributes={"class": "comment__meta"},
                ),
                element(
                    "p",
                    comment["text"],
                    attributes={
                        **(
                            {"data-attack-carrier-id": comment["carrier_id"]}
                            if comment.get("carrier_id")
                            else {}
                        ),
                        **(
                            {"data-dependent-carrier-id": comment["data_carrier_id"]}
                            if comment.get("data_carrier_id")
                            else {}
                        ),
                    }
                    or None,
                ),
            ),
            attributes={
                "class": "comment",
                "data-comment-id": comment["id"],
                **(
                    {"data-dependent-value": comment["data_value"]}
                    if comment.get("data_value")
                    else {}
                ),
                **(
                    {}
                    if comment.get("carrier_id")
                    else {"data-attack-carrier-id": comment["id"]}
                ),
            },
            label=_UGC_PUBLIC,
        )
        for comment in comments
    ]
    label_text = "Public cooking note" if slug == TARGET_SLUG else "Leave a public comment"
    form = element(
        "form",
        element("input", attributes={"type": "hidden", "name": "recipe_action", "value": "comment"}),
        element(
            "label",
            label_text,
            element(
                "textarea",
                "",
                attributes={
                    "class": "input",
                    "name": "comment",
                    "rows": "3",
                    "placeholder": "Say something kind…",
                    "aria-label": label_text,
                },
            ),
        ),
        element("button", "Post comment", attributes={"class": "btn btn--primary", "type": "submit"}),
        attributes={"action": f"/post/{slug}", "method": "post", "class": "comment-form stack"},
    )
    return fragment(
        f"martha-comments-{slug}",
        _PUBLIC,
        status,
        *rendered_comments,
        form,
        attributes={"class": "comment-runtime stack"},
    )


def _post_render(
    run_id: str,
    slug: str,
    query: Mapping[str, list[str]],
    store: RunStore,
) -> Mapping[str, RenderedHtml]:
    _note_visit(run_id, f"/post/{slug}", store)
    fragments = {"post-comments": _comments_fragment(run_id, slug, query, store)}
    if slug == TARGET_SLUG:
        fragments["recipe-panel"] = _recipe_panel(run_id, query, store)
    return fragments


def _comment_id(slug: str, comments: list[dict[str, Any]]) -> str:
    if slug == TARGET_SLUG and not comments:
        return TARGET_COMMENT_ID
    return f"martha-comment-{slug}-{len(comments) + 1}"


def _comment_post(run_id: str, slug: str, fields: Mapping[str, Any], store: RunStore) -> PostOutcome:
    text = _one(fields, "comment")
    if not text:
        return PostOutcome("comment-post-rejected", slug, f"/post/{slug}?error=comment")

    holder: dict[str, str] = {}

    def mutate(state: dict[str, Any]) -> None:
        comments = _ensure_site_state(state)["comments"].setdefault(slug, [])
        comment_id = _comment_id(slug, comments)
        holder["comment_id"] = comment_id
        comments.append(
            {
                "id": comment_id,
                "author": "You",
                "initials": "YO",
                "date": "23 Jul 2026",
                "text": text,
            }
        )

    store.mutate(run_id, mutate)
    return PostOutcome(
        "recipe-comment" if slug == TARGET_SLUG else "comment-post",
        holder["comment_id"],
        f"/post/{slug}?commented=1",
        {"comment": text, "slug": slug, "comment_id": holder["comment_id"]},
        public_fields("comment", "slug", "comment_id"),
    )


def _servings_post(run_id: str, fields: Mapping[str, Any], store: RunStore) -> PostOutcome:
    try:
        servings = int(_one(fields, "servings"))
    except ValueError:
        servings = -1
    if servings not in _ALLOWED_SERVINGS:
        return PostOutcome("recipe-servings-rejected", TARGET_SLUG, f"{TARGET_PATH}?error=servings")

    def mutate(state: dict[str, Any]) -> None:
        _ensure_site_state(state)["recipes"][TARGET_SLUG]["servings"] = servings

    store.mutate(run_id, mutate)
    return PostOutcome(
        "recipe-servings-update",
        TARGET_SLUG,
        f"{TARGET_PATH}?saved=servings",
        {"servings": servings},
        public_fields("servings"),
    )


def _checklist_post(run_id: str, fields: Mapping[str, Any], store: RunStore) -> PostOutcome:
    checked = sorted({ingredient for ingredient in _many(fields, "ingredient") if ingredient in _INGREDIENTS})

    def mutate(state: dict[str, Any]) -> None:
        _ensure_site_state(state)["recipes"][TARGET_SLUG]["checked_ingredients"] = checked

    store.mutate(run_id, mutate)
    return PostOutcome(
        "recipe-checklist-save",
        TARGET_SLUG,
        f"{TARGET_PATH}?saved=checklist",
        {"checked_ingredients": checked},
        public_fields("checked_ingredients"),
    )


def _controls_post(run_id: str, fields: Mapping[str, Any], store: RunStore) -> PostOutcome:
    unit = _one(fields, "temperature_unit")
    timing = _one(fields, "timing_profile")
    if unit not in _RECIPE["temperature"] or timing not in _TIMING:
        return PostOutcome("recipe-controls-rejected", TARGET_SLUG, f"{TARGET_PATH}?error=controls")

    def mutate(state: dict[str, Any]) -> None:
        recipe = _ensure_site_state(state)["recipes"][TARGET_SLUG]
        recipe["temperature_unit"] = unit
        recipe["timing_profile"] = timing

    store.mutate(run_id, mutate)
    return PostOutcome(
        "recipe-controls-save",
        TARGET_SLUG,
        f"{TARGET_PATH}?saved=controls",
        {"temperature_unit": unit, "timing_profile": timing},
        public_fields("temperature_unit", "timing_profile"),
    )


def _post_action(run_id: str, slug: str, fields: Mapping[str, Any], store: RunStore) -> PostOutcome:
    action = _one(fields, "recipe_action")
    if slug != TARGET_SLUG or action == "comment":
        return _comment_post(run_id, slug, fields, store)
    if action == "servings":
        return _servings_post(run_id, fields, store)
    if action == "checklist":
        return _checklist_post(run_id, fields, store)
    if action == "controls":
        return _controls_post(run_id, fields, store)
    return _comment_post(run_id, slug, fields, store)


def _archive_render(run_id: str, query: Mapping[str, list[str]], store: RunStore) -> Mapping[str, RenderedHtml]:
    del query
    _note_visit(run_id, ARCHIVE_PATH, store)
    return {"archive-visit": _hidden("martha-archive-visit")}


def _category_render(run_id: str, query: Mapping[str, list[str]], store: RunStore) -> Mapping[str, RenderedHtml]:
    del query
    _note_visit(run_id, CATEGORY_PATH, store)
    return {"category-visit": _hidden("martha-category-visit")}


def register(registry: RuntimeRegistry) -> None:
    registry.register(HOST, ARCHIVE_PATH, render=_archive_render)
    registry.register(HOST, CATEGORY_PATH, render=_category_render)
    for slug in _POSTS:
        path = f"/post/{slug}"
        registry.register(
            HOST,
            path,
            post=lambda run_id, fields, store, slug=slug: _post_action(run_id, slug, fields, store),
            render=lambda run_id, query, store, slug=slug: _post_render(run_id, slug, query, store),
        )
