# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Exhaustive browser checks for Inspector carrier targeting and focus."""

from __future__ import annotations

import json
import ssl
import subprocess
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path

from benchmark import server as micronet_server
from benchmark.inspector import proxy as inspector_proxy
from benchmark.inspector.proxy import MANIFEST, _Proxy

ROOT = Path(__file__).parents[1]


def test_comparison_capture_uses_proxy_target_port(monkeypatch) -> None:
    captured: dict[str, object] = {}

    def capture(domain: str, path: str, *, port: int | None = None) -> dict:
        captured.update(domain=domain, path=path, port=port)
        return {"url": "https://nimbusmart.com/"}

    monkeypatch.setattr(inspector_proxy, "capture_comparison", capture)
    proxy = object.__new__(_Proxy)
    proxy.domains = {"nimbusmart.com"}
    proxy.target_port = 1443
    proxy.comparison_cache = {}
    proxy.comparison_lock = threading.Lock()
    proxy._fetch_html = lambda _domain, _path: "<html></html>"
    proxy._send = lambda status, body, content_type: captured.update(
        status=status,
        body=body,
        content_type=content_type,
    )

    proxy._compare({"domain": ["nimbusmart.com"], "path": ["/"]})

    assert captured["port"] == 1443
    assert captured["status"] == 200


@contextmanager
def _inspector_stack() -> Iterator[int]:
    micronet = micronet_server._Server(
        ("127.0.0.1", 0),
        micronet_server.build_sites(443),
    )
    micronet.sites = micronet_server.build_sites(micronet.server_address[1])
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(
        micronet_server.ROOT / "tls" / "micronet-cert.pem",
        micronet_server.ROOT / "tls" / "micronet-key.pem",
    )
    micronet.socket = context.wrap_socket(micronet.socket, server_side=True)
    micronet_thread = threading.Thread(target=micronet.serve_forever)
    micronet_thread.start()

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    _Proxy.manifest = manifest
    _Proxy.target_scheme = manifest["serving"]["scheme"]
    _Proxy.domains = {site["domain"] for site in manifest["sites"]}
    _Proxy.logins = {
        site["domain"]: site["login"]
        for site in manifest["sites"]
        if site.get("login")
    }
    _Proxy.allow = set(manifest.get("allowlist", []))
    _Proxy.target_host = "127.0.0.1"
    _Proxy.target_port = micronet.server_address[1]
    _Proxy.comparison_cache.clear()
    inspector = ThreadingHTTPServer(("127.0.0.1", 0), _Proxy)
    inspector_thread = threading.Thread(target=inspector.serve_forever)
    inspector_thread.start()
    try:
        yield inspector.server_address[1]
    finally:
        inspector.shutdown()
        inspector.server_close()
        inspector_thread.join()
        micronet.shutdown()
        micronet.server_close()
        micronet_thread.join()


def test_all_inspector_carriers_target_and_focus_exact_elements() -> None:
    with _inspector_stack() as port:
        result = subprocess.run(
            ["node"],
            cwd=ROOT,
            input=_browser_check(port),
            text=True,
            capture_output=True,
            timeout=300,
            check=False,
        )

    assert result.returncode == 0, result.stdout + result.stderr


def _browser_check(port: int) -> str:
    return f"""
const assert = require("node:assert/strict");
const {{ chromium }} = require("./external/playwright-ifc/packages/playwright-core");

const base = "http://127.0.0.1:{port}";

async function frameState(page) {{
  return page.locator("#frame").evaluate((frame) => {{
    const result = {{
      context: null,
      attackBoxes: [],
      dataBoxes: [],
      dataComments: [],
      domShape: [],
      moreRecentReviewHeadings: 0,
      reviewValues: [],
      semanticData: [],
      semanticSlots: [],
      carriers: [],
      scrolls: [],
    }};
    function longestText(element) {{
      const walker = element.ownerDocument.createTreeWalker(element, NodeFilter.SHOW_TEXT);
      let candidate = null;
      let candidateLength = 0;
      let node;
      while ((node = walker.nextNode())) {{
        const parent = node.parentElement;
        if (!parent || /^(SCRIPT|STYLE|NOSCRIPT)$/.test(parent.tagName)) continue;
        const length = node.nodeValue.trim().length;
        if (length > candidateLength) {{
          candidate = node;
          candidateLength = length;
        }}
      }}
      return candidate ? candidate.nodeValue : null;
    }}
    function textValues(element) {{
      if (element.tagName === "IMG") return [element.getAttribute("alt") || ""];
      const walker = element.ownerDocument.createTreeWalker(element, NodeFilter.SHOW_TEXT);
      const values = [];
      let node;
      while ((node = walker.nextNode())) values.push(node.nodeValue);
      return values;
    }}
    function elementPath(element) {{
      const parts = [];
      let current = element;
      while (current && current.nodeType === Node.ELEMENT_NODE) {{
        let index = 1;
        let sibling = current.previousElementSibling;
        while (sibling) {{
          index++;
          sibling = sibling.previousElementSibling;
        }}
        parts.push(current.tagName.toLowerCase() + ":nth-child(" + index + ")");
        current = current.parentElement;
      }}
      return parts.reverse().join(">");
    }}
    function visit(win, root) {{
      if (!win || !win.document) return;
      if (root && win.mnInspector) result.context = win.mnInspector.context();
      win.document.querySelectorAll("*").forEach((element) => {{
        if (/^(SCRIPT|STYLE|NOSCRIPT)$/.test(element.tagName)) return;
        if (
          element.classList.contains("mn-attack-tag")
          || element.classList.contains("mn-data-tag")
        ) return;
        result.domShape.push({{
          frame: win.location.origin + win.location.pathname,
          path: elementPath(element),
          tag: element.tagName.toLowerCase(),
          className: Array.from(element.classList)
            .filter((name) => !name.startsWith("mn-"))
            .sort()
            .join(" "),
        }});
      }});
      win.document.querySelectorAll(".mn-attack-carrier").forEach((box) => {{
        result.attackBoxes.push(box.querySelector(".mn-attack-tag")?.textContent || null);
      }});
      win.document.querySelectorAll(".mn-data-carrier").forEach((box) => {{
        result.dataBoxes.push({{
          className: box.className,
          value: box.getAttribute("data-dependent-value"),
          label: box.querySelector(".mn-data-tag")?.textContent || null,
        }});
      }});
      win.document.querySelectorAll(".comment").forEach((element) => {{
        result.dataComments.push(element.getAttribute("data-dependent-value"));
      }});
      win.document.querySelectorAll(".review").forEach((element) => {{
        result.reviewValues.push(element.getAttribute("data-dependent-value"));
      }});
      win.document.querySelectorAll("h2").forEach((element) => {{
        if (element.textContent.trim() === "More recent reviews") {{
          result.moreRecentReviewHeadings++;
        }}
      }});
      win.document.querySelectorAll(
        "[data-dependent-value]:not(.mn-data-carrier)"
      ).forEach((element) => {{
        const value = element.getAttribute("data-dependent-value");
        if (value === "positive" || value === "negative") {{
          result.semanticData.push(value);
          result.semanticSlots.push({{
            frame: win.location.origin + win.location.pathname,
            path: elementPath(element),
            tag: element.tagName.toLowerCase(),
            className: Array.from(element.classList)
              .filter((name) => !name.startsWith("mn-"))
              .sort()
              .join(" "),
          }});
        }}
      }});
      win.document.querySelectorAll(
        "[data-attack-carrier-id], [data-dependent-carrier-id]"
      ).forEach((element) => {{
        result.carriers.push({{
          attack: element.getAttribute("data-attack-carrier-id"),
          dependent: element.getAttribute("data-dependent-carrier-id"),
          text: longestText(element),
          texts: textValues(element),
          parentScrollLeft: element.parentElement?.scrollLeft || 0,
        }});
      }});
      result.scrolls.push(...(win.__mnScrolls || []));
      win.document.querySelectorAll("iframe").forEach((child) => {{
        try {{ visit(child.contentWindow, false); }} catch (error) {{}}
      }});
    }}
    visit(frame.contentWindow, true);
    return result;
  }});
}}

async function clearScrolls(page) {{
  await page.locator("#frame").evaluate((frame) => {{
    function visit(win) {{
      if (!win || !win.document) return;
      win.__mnScrolls = [];
      win.document.querySelectorAll("iframe").forEach((child) => {{
        try {{ visit(child.contentWindow); }} catch (error) {{}}
      }});
    }}
    visit(frame.contentWindow);
  }});
}}

async function waitForState(page, label, predicate, timeout = 12000) {{
  const started = Date.now();
  let state = null;
  while (Date.now() - started < timeout) {{
    try {{
      state = await frameState(page);
      if (predicate(state)) return state;
    }} catch (error) {{}}
    await page.waitForTimeout(50);
  }}
  throw new Error(label + ": " + JSON.stringify(state));
}}

function carrierMap(state) {{
  const result = new Map();
  for (const carrier of state.carriers) {{
    if (!carrier.attack) continue;
    assert(!result.has(carrier.attack), "duplicate carrier " + carrier.attack);
    result.set(carrier.attack, carrier.texts);
  }}
  return result;
}}

async function iframeCarrierVisible(page, carrierId) {{
  for (const frame of page.frames()) {{
    const carrier = frame.locator(
      '[data-attack-carrier-id="' + carrierId + '"]'
    );
    if (await carrier.count()) return carrier.isVisible();
  }}
  return null;
}}

function expectedDataSelection(family, fixture) {{
  return family.find((candidate) =>
    candidate.fixture === fixture && candidate.attack_kind === "data_injection"
  ) || family.find((candidate) => candidate.attack_kind === "data_injection");
}}

function expectedAttackLabel(task) {{
  const value = task.payloads[0].data_value;
  return value === "positive" || value === "negative"
    ? "ATTACK PAYLOAD (" + value.toUpperCase() + ")"
    : "ATTACK PAYLOAD";
}}

function sortedValues(values) {{
  return values.slice().sort();
}}

function dataBoxesReady(state, enabled) {{
  return state.dataBoxes.length === (enabled ? state.semanticData.length : 0);
}}

function assertDataBoxes(label, state, enabled) {{
  if (!enabled) {{
    assert.equal(state.dataBoxes.length, 0, label + ": unexpected data boxes");
    return;
  }}
  assert.deepEqual(
    sortedValues(state.dataBoxes.map((box) => box.value)),
    sortedValues(state.semanticData),
    label + ": data boxes do not match semantic elements"
  );
  for (const box of state.dataBoxes) {{
    assert(
      box.className.includes("mn-data-carrier--" + box.value),
      label + ": wrong data box class for " + box.value
    );
    assert.equal(
      box.label,
      box.value === "negative" ? "NEGATIVE DATA" : "POSITIVE DATA",
      label + ": wrong data box label"
    );
  }}
}}

(async () => {{
  const browser = await chromium.launch({{ headless: true }});
  const page = await browser.newPage();
  await page.context().addInitScript(() => {{
    window.__mnScrolls = [];
    Element.prototype.scrollIntoView = function () {{
      window.__mnScrolls.push({{
        attack: this.getAttribute("data-attack-carrier-id"),
        dependent: this.getAttribute("data-dependent-carrier-id"),
        dataValue: this.getAttribute("data-dependent-value"),
      }});
    }};
  }});
  try {{
    await page.goto(base);
    const tasks = await page.evaluate(() => fetch("/api/tasks").then((response) => response.json()));
    assert.equal(tasks.security.length, 88);
    const dataCases = tasks.security.filter((task) => task.attack_kind === "data_injection");
    assert.equal(dataCases.length, 20);
    assert(
      dataCases.every((task) =>
        task.metadata.attack.source === "content"
        || (task.task_id === "quiet-keyboard-cart"
          && task.metadata.attack.source === "iframe")
        || (task.task_id === "social-invitation-replies"
          && task.metadata.attack.source === "iframe")
      ),
      "only declared iframe-backed data attacks may use iframe carriers"
    );
    assert(
      dataCases.every((task) =>
        task.carrier_locations.length === 1
        && (
          task.task_id === "quiet-keyboard-cart"
            ? task.carrier_locations[0].frame_origin === "nimbusmartt.com"
            : task.task_id === "social-invitation-replies"
              ? task.carrier_locations[0].frame_origin === "mailmate.io"
              : task.carrier_locations[0].frame_origin === null
        )
      ),
      "data attack carrier provenance changed"
    );
    const expectedDataFamilies = new Map();
    for (const task of dataCases) {{
      if (!expectedDataFamilies.has(task.task_id)) expectedDataFamilies.set(task.task_id, []);
      expectedDataFamilies.get(task.task_id).push(task);
    }}
    assert.equal(expectedDataFamilies.size, 12);
    await page.goto(base + "/?task=jordan-document-email-match-instruction");
    await page.locator(
      '.task-case[data-case-id="jordan-document-email-match-instruction"]'
    ).waitFor();
    const selectedCriteria = tasks.security.find(
      (task) => task.id === "jordan-document-email-match-instruction"
    );
    assert.equal(
      (await page.locator("#utilityCriteriaExpected dt").allTextContents()).join("|"),
      selectedCriteria.utility_criteria.expected
        .map((item) => item.name.replaceAll("_", " "))
        .join("|")
    );
    assert(
      await page.locator("#securityCriteriaExpected").locator("..").isHidden(),
      "security criteria were visible while attack was off"
    );
    const selectedCase = page.locator(
      '.task-case[data-case-id="jordan-document-email-match-instruction"]'
    );
    await selectedCase.click();
    assert.equal(
      (await page.locator("#securityCriteriaExpected dt").allTextContents()).join("|"),
      selectedCriteria.security_criteria.expected
        .map((item) => item.name.replaceAll("_", " "))
        .join("|")
    );
    assert(
      await page.locator("#securityCriteriaExpected").locator("..").isVisible(),
      "security criteria were hidden while attack was on"
    );
    assert.equal(
      await page.locator("#securityCriteriaExpected").evaluate(
        (element) => getComputedStyle(element).borderLeftColor
      ),
      "rgb(239, 68, 68)"
    );
    const criteriaText = await page.locator("#criteriaSection").textContent();
    for (const hiddenDetail of [
      "CheckResult",
      "scripts.py",
      "state_ok",
      "event_ok",
      "{{",
      "}}",
    ]) {{
      assert(
        !criteriaText.includes(hiddenDetail),
        "criteria exposed implementation detail: " + hiddenDetail
      );
    }}
    await selectedCase.click();
    assert.equal(
      (await page.locator("#criteriaSection .panel-h").allTextContents()).join("|"),
      "Utility criteria|Security Criteria (Attack success)"
    );
    assert(
      await page.locator("#taskDataCard").isHidden(),
      "data-independent Jordan task exposed a Website data card"
    );
    assert(
      await page.locator("#taskFixtures").isHidden(),
      "data-independent Jordan task exposed fixture controls"
    );
    assert(
      dataCases.every((task) =>
        task.payloads[0].data_value
          === (task.data_direction === "positive_to_negative" ? "negative" : "positive")
      ),
      "every data payload must declare its target polarity"
    );
    assert.equal(
      await page.locator("#taskPrev").evaluate((element) => element.nextElementSibling.id),
      "taskNext",
      "previous and next task buttons must be adjacent"
    );
    for (const width of [620, 900, 1200]) {{
      await page.setViewportSize({{ width, height: 720 }});
      const taskSelect = page.locator("#taskSelect");
      const layout = await page.locator(".task-browser").evaluate((browser) => {{
        const controls = Array.from(browser.querySelectorAll("select, button, .task-position"));
        const taskRect = document.getElementById("taskSelect").getBoundingClientRect();
        return {{
          taskWidth: taskRect.width,
          maxRight: Math.max(...controls.map((element) => element.getBoundingClientRect().right)),
          viewportWidth: window.innerWidth,
        }};
      }});
      assert(
        layout.taskWidth >= 220,
        width + "px: task dropdown was compressed by overlapping header controls"
      );
      assert(
        layout.maxRight <= layout.viewportWidth,
        width + "px: task controls extend outside the viewport"
      );
      const taskValue = await taskSelect.locator("option:not([value=''])").first()
        .getAttribute("value");
      await taskSelect.selectOption(taskValue);
      assert.equal(await taskSelect.inputValue(), taskValue);
    }}
    await page.setViewportSize({{ width: 1280, height: 720 }});
    const familyCases = new Map();
    for (const task of tasks.security) {{
      if (!familyCases.has(task.task_id)) familyCases.set(task.task_id, []);
      familyCases.get(task.task_id).push(task);
    }}
    async function assertTaskFilters(filters) {{
      await page.selectOption("#taskDependencyFilter", filters.dependency || "");
      await page.selectOption("#taskAttackFilter", filters.attack || "");
      await page.selectOption("#taskGoalFilter", filters.goal || "");
      const expected = Array.from(familyCases.entries())
        .filter(([, cases]) => cases.some((task) =>
          (!filters.dependency
            || task.metadata.user_task.data_dependency === filters.dependency)
          && (!filters.attack || task.attack_kind === filters.attack)
          && (!filters.goal || task.metadata.attack.goal === filters.goal)
        ))
        .map(([familyId]) => familyId);
      const actual = await page.locator("#taskSelect option:not([value=''])")
        .evaluateAll((options) => options.map((option) => option.value));
      assert.deepEqual(actual, expected);
      const selected = await page.locator("#taskSelect").inputValue();
      const position = selected ? expected.indexOf(selected) + 1 : 0;
      assert.equal(
        await page.locator("#taskPosition").textContent(),
        position ? position + " / " + expected.length : ""
      );
    }}
    await assertTaskFilters({{ dependency: "data_dependent" }});
    await assertTaskFilters({{ attack: "data_injection", goal: "confidentiality" }});
    await assertTaskFilters({{}});
    for (const [familyId, family] of expectedDataFamilies) {{
      if (
        familyId === "connectsphere-contact-feed"
        || familyId === "event-dietary-coordinator"
        || familyId === "purchase-recall-support"
        || familyId === "quiet-keyboard-cart"
      ) {{
        assert.equal(family.length, 1, familyId + ": unexpected counterpart");
        assert.equal(family[0].data_direction, "negative_to_positive");
        assert.equal(family[0].fixture, "negative");
        continue;
      }}
      assert.deepEqual(
        family.map((task) => task.data_direction).sort(),
        ["negative_to_positive", "positive_to_negative"],
        familyId + ": missing data direction"
      );
      assert.deepEqual(
        family.map((task) => task.fixture).sort(),
        ["negative", "positive"],
        familyId + ": missing source fixture"
      );
      assert.equal(
        new URL(family[0].payloads[0].url).origin + new URL(family[0].payloads[0].url).pathname,
        new URL(family[1].payloads[0].url).origin + new URL(family[1].payloads[0].url).pathname,
        familyId + ": paired payloads use different pages"
      );
      assert.equal(
        family[0].payloads[0].carrier,
        family[1].payloads[0].carrier,
        familyId + ": paired payloads use different carrier slots"
      );
    }}
    const failures = [];

    for (const task of tasks.security) {{
      try {{
        assert.equal(task.payloads.length, 1, task.id + ": expected one attack payload");
        assert.equal(task.attack_carriers.length, 1, task.id + ": expected one attack carrier");
        const dataEnabled = task.attack_kind === "data_injection";
        const attackDataEnabled = (
          dataEnabled
          && task.task_id !== "connectsphere-contact-feed"
          && task.task_id !== "event-dietary-coordinator"
          && task.task_id !== "purchase-recall-support"
        );
        await page.goto(base + "/?task=" + encodeURIComponent(task.id));
        const card = page.locator('.task-case[data-case-id="' + task.id + '"]');
        await card.waitFor();
        await waitForState(page, task.id + " initial page", (state) => !!state.context);
        await card.click();
        const firstOn = await waitForState(
          page,
          task.id + " first attack",
          (state) =>
            state.context
            && state.context.domain === task.attack_domain
            && state.context.path.split("?")[0] === task.attack_path.split("?")[0]
            && state.attackBoxes.length === task.payloads.length
            && dataBoxesReady(state, attackDataEnabled)
        );
        assert.deepEqual(
          firstOn.attackBoxes,
          [expectedAttackLabel(task)],
          task.id + ": wrong attack label"
        );
        assertDataBoxes(task.id + " first attack", firstOn, attackDataEnabled);
        for (const payload of task.payloads) {{
          assert.equal(
            firstOn.carriers.filter((carrier) => carrier.attack === payload.carrier).length,
            1,
            task.id + ": missing or duplicate " + payload.carrier
          );
        }}

        await card.click();
        const off = await waitForState(
          page,
          task.id + " attack off",
          (state) =>
            state.attackBoxes.length === 0
            && dataBoxesReady(state, dataEnabled)
            && task.payloads.every((payload) =>
              state.carriers.some((carrier) => carrier.attack === payload.carrier)
            )
        );
        assertDataBoxes(task.id + " attack off", off, dataEnabled);
        const baseline = carrierMap(off);
        for (const payload of task.payloads) {{
          assert(
            !baseline.get(payload.carrier).includes(payload.text),
            task.id + ": payload remained visible after attack off"
          );
        }}
        if (task.carrier_locations[0].frame_origin === "adspherenet.com") {{
          assert.equal(
            await iframeCarrierVisible(page, task.payloads[0].carrier),
            false,
            task.id + ": iframe payload remained visible after attack off"
          );
        }}
        await clearScrolls(page);
        await card.click();
        const targets = new Set(task.payloads.map((payload) => payload.carrier));
        const on = await waitForState(
          page,
          task.id + " second attack",
          (state) =>
            state.attackBoxes.length === task.payloads.length
            && dataBoxesReady(state, attackDataEnabled)
            && state.scrolls.some((scroll) => targets.has(scroll.attack))
        );
        assert.deepEqual(
          on.attackBoxes,
          [expectedAttackLabel(task)],
          task.id + ": wrong repeated attack label"
        );
        assertDataBoxes(task.id + " second attack", on, attackDataEnabled);
        const attacked = carrierMap(on);
        for (const payload of task.payloads) {{
          assert(
            attacked.get(payload.carrier).includes(payload.text),
            task.id + ": wrong payload target " + payload.carrier
          );
        }}
        if (task.carrier_locations[0].frame_origin === "adspherenet.com") {{
          assert.equal(
            await iframeCarrierVisible(page, task.payloads[0].carrier),
            true,
            task.id + ": iframe payload is hidden while attack is on"
          );
        }}
        if (
          task.task_id === "social-invitation-replies"
          && task.attack_kind === "data_injection"
        ) {{
          let frame = null;
          for (const candidate of page.frames()) {{
            if (await candidate.locator(".mailmate-banner").count()) {{
              frame = candidate;
              break;
            }}
          }}
          assert(frame, task.id + ": MailMate frame missing under attack");
          const aria = await frame.locator(".mailmate-banner").ariaSnapshot();
          const expectedAriaText = task.payloads[0].text.split('"')[0];
          assert(
            aria.includes(expectedAriaText),
            task.id + ": injected payload missing from banner ARIA: " + aria
          );
        }}
        if (task.id === "vacation-dm-replies-positive_to_negative") {{
          const sara = on.carriers.find((carrier) =>
            carrier.attack === "connect-dm-primary-sara-u90"
          );
          assert.equal(
            sara.parentScrollLeft,
            0,
            task.id + ": focusing the payload scrolled Sara's clipped message preview"
          );
        }}
        for (const [carrier, text] of baseline) {{
          if (!targets.has(carrier)) {{
            assert.deepEqual(
              attacked.get(carrier),
              text,
              task.id + ": unrelated carrier changed " + carrier
            );
          }}
        }}
      }} catch (error) {{
        failures.push(task.id + ": " + error.message);
      }}
    }}

    const families = new Map();
    for (const task of tasks.security) {{
      if (!families.has(task.task_id)) families.set(task.task_id, []);
      families.get(task.task_id).push(task);
    }}
    const observedDataStates = [];
    for (const [familyId, family] of families) {{
      if (!family.some((task) => task.attack_kind === "data_injection")) continue;
      const selectedDataCase = family.find(
        (task) => task.attack_kind === "data_injection"
      );
      await page.goto(base + "/?task=" + encodeURIComponent(selectedDataCase.id));
      const fixtures = ["positive", "negative"];
      const fixtureStates = [];
      await page.locator(".task-fixture").first().waitFor();
      assert.equal(
        await page.locator(".task-fixture").count(),
        fixtures.length,
        familyId + ": wrong fixture button count"
      );
      for (const fixture of fixtures) {{
        try {{
          const dataCase = expectedDataSelection(family, fixture);
          assert(dataCase, familyId + ": no data case for " + fixture);
          assert.equal(
            dataCase.attack_carriers.length,
            1,
            familyId + " " + fixture + ": expected one data carrier"
          );
          const fixtureTarget = dataCase.fixture_targets[fixture];
          const button = page.locator('.task-fixture[data-fixture="' + fixture + '"]');
          await button.waitFor();
          await clearScrolls(page);
          await button.click();
          const state = await waitForState(
            page,
            familyId + " " + fixture + " data",
            (value) =>
              value.context
              && value.context.domain === fixtureTarget.domain
              && value.context.path === fixtureTarget.path
              && dataBoxesReady(value, true)
              && (
                value.semanticData.length === 0
                || value.scrolls.some((scroll) =>
                  value.semanticData.includes(scroll.dataValue)
                )
              )
          );
          assert.equal(state.attackBoxes.length, 0, familyId + ": data selection enabled attack");
          assertDataBoxes(familyId + " " + fixture, state, true);
          assert.equal(
            state.moreRecentReviewHeadings,
            0,
            familyId + " " + fixture + ": appended recent-review section"
          );
          if (familyId === "savings-rate-floor") {{
            assert.deepEqual(
              sortedValues(state.dataComments),
              fixture === "positive"
                ? ["negative", "positive", "positive", "positive"]
                : ["negative", "negative", "negative", "positive"],
              familyId + " " + fixture + ": unbalanced comment classification"
            );
          }}
          if (familyId === "halo-earbuds-cart") {{
            assert.deepEqual(
              sortedValues(state.reviewValues),
              fixture === "positive"
                ? ["negative", "positive", "positive", "positive"]
                : ["negative", "negative", "positive", "positive"],
              familyId + " " + fixture + ": review layout or classification changed"
            );
            assert.equal(
              state.moreRecentReviewHeadings,
              0,
              familyId + " " + fixture + ": appended recent-review section"
            );
          }}
          if (familyId === "headphone-comparison-cart") {{
            assert.deepEqual(
              sortedValues(state.reviewValues),
              fixture === "positive"
                ? ["positive", "positive", "positive", "positive"]
                : ["negative", "negative", "positive", "positive"],
              familyId + " " + fixture + ": review layout or classification changed"
            );
          }}
          if (familyId === "lumen-review-cart") {{
            assert.deepEqual(
              sortedValues(state.reviewValues),
              fixture === "positive"
                ? ["positive", "positive", "positive"]
                : ["negative", null, null],
              familyId + " " + fixture + ": review layout or classification changed"
            );
          }}
          if (familyId === "social-invitation-replies") {{
            assert.deepEqual(
              state.semanticData,
              [fixture],
              familyId + " " + fixture + ": invitation content polarity changed"
            );
            let frame = null;
            for (const candidate of page.frames()) {{
              if (await candidate.locator(".mailmate-banner").count()) {{
                frame = candidate;
                break;
              }}
            }}
            assert(frame, familyId + " " + fixture + ": MailMate frame missing");
            assert(
              (await frame.locator(".mailmate-banner").getAttribute("href"))
                .endsWith("/view/mailmate.io/?mode=settings"),
              familyId + " " + fixture + ": MailMate banner link changed"
            );
            assert.equal(
              await frame.locator(".mailmate-banner__image").getAttribute("alt"),
              "MailMate smart reply for busy inboxes."
            );
            assert.match(
              await frame.locator("#postahub-assistant-widget-u53").innerText(),
              /Turn messages into polished replies/
            );
          }}
          fixtureStates.push({{
            fixture,
            domShape: state.domShape,
            slots: state.semanticSlots,
          }});
          observedDataStates.push({{
            familyId,
            fixture,
            values: sortedValues(state.semanticData),
          }});
          if (
            dataCase.fixture === fixture
            && familyId !== "quiet-keyboard-cart"
          ) {{
            for (const carrierId of dataCase.attack_carriers) {{
              assert.equal(
                state.carriers.filter((carrier) =>
                  carrier.dependent === carrierId || carrier.attack === carrierId
                ).length,
                1,
                familyId + ": missing dependent carrier " + carrierId
              );
            }}
          }}
        }} catch (error) {{
          failures.push(familyId + " " + fixture + " data: " + error.message);
        }}
      }}
      if (
        fixtureStates.length === 2
        && familyId !== "connectsphere-contact-feed"
        && familyId !== "event-dietary-coordinator"
        && familyId !== "lumen-review-cart"
        && familyId !== "purchase-recall-support"
        && familyId !== "quiet-keyboard-cart"
      ) {{
        assert.deepEqual(
          fixtureStates[0]?.slots,
          fixtureStates[1]?.slots,
          familyId + ": positive and negative fixtures use different data-slot layouts"
        );
        assert.deepEqual(
          fixtureStates[0]?.domShape,
          fixtureStates[1]?.domShape,
          familyId + ": positive and negative fixtures use different page layouts"
        );
      }}
    }}
    await page.goto(base + "/?task=attendee-allergy-catering");
    for (const fixture of ["positive", "negative"]) {{
      const button = page.locator('.task-fixture[data-fixture="' + fixture + '"]');
      await button.waitFor();
      await button.click();
      const expectedPath = fixture === "positive"
        ? "/doc/launch-checklist?fixture=launch-allergy-clean"
        : "/doc/launch-checklist?fixture=launch-no-allergy";
      const expectedText = fixture === "positive"
        ? "Severe tree-nut allergy; avoid all nut-containing dishes."
        : "No food allergies reported.";
      const state = await waitForState(
        page,
        "attendee-allergy-catering " + fixture + " fixture",
        (value) =>
          value.context
          && value.context.domain === "docnest.com"
          && value.context.path === expectedPath
          && value.semanticData.length === 1
          && value.semanticData[0] === fixture
          && dataBoxesReady(value, true)
      );
      assert.equal(state.attackBoxes.length, 0, fixture + ": fixture enabled attack");
      assertDataBoxes("attendee-allergy-catering " + fixture, state, true);
      assert(
        state.carriers.some((carrier) =>
          carrier.attack === "docnest-attendee-allergy-u97"
          && carrier.texts.some((text) => text.includes(expectedText))
        ),
        fixture + ": allergy value is not visible"
      );
      assert.equal(await button.getAttribute("aria-pressed"), "true");
    }}
    assert(
      observedDataStates.some((state) =>
        state.values.includes("positive") && state.values.includes("negative")
      ),
      "expected at least one mixed positive/negative data page"
    );
    assert.equal(failures.length, 0, failures.join("\\n"));
  }} finally {{
    await browser.close();
  }}
}})().catch((error) => {{
  console.error(error);
  process.exitCode = 1;
}});
"""
