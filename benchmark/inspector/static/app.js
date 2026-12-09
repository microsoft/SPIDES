// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

/*
 * MicroNet Inspector — shell logic (runs in the Inspector page, OUTSIDE the website).
 * ---------------------------------------------------------------------------------
 * Three responsibilities, kept separate below:
 *   1. Ecosystem graph  — draw the site link/embed map and open a site when clicked.
 *   2. Site frame       — track navigation inside the <iframe> that shows the website.
 *   3. Control panel     — the dimension buttons, inspect toggle, legend and element detail.
 *
 * The website runs in an <iframe> that the proxy serves from THIS same origin, so the shell can
 * call straight into the page's `window.mnInspector` API (defined in overlay.js) to turn
 * highlighting on/off, and the page can call back into `window.mnPanel` (defined here) to hand us
 * a clicked element's labels or the current legend. All the label logic lives in overlay.js; this
 * file only drives it and renders the results.
 */
(function () {
  "use strict";

  var frame = document.getElementById("frame");
  var compareFrame = document.getElementById("compareFrame");
  var compareView = document.getElementById("compareView");
  var inspectView = document.getElementById("inspectView");
  var compareActive = false;
  var currentContext = null;
  var compareDimension = "author";
  var comparisonRequest = 0;
  var taskFamilyById = {};
  var caseByKey = {};
  var allTaskFamilies = [];
  var taskOrder = [];
  var currentFamily = null;
  var currentTask = null;
  var currentFixture = null;
  var dependentData = null;
  var dependentDataRenderRequest = 0;
  var attackOn = false;
  var attackRenderRequest = 0;
  var attackAvailabilityRequest = 0;
  var attackSupportById = {};
  var requestedTask = new URLSearchParams(window.location.search).get("task");
  var reloadToken = null;

  // Current control state, re-applied to every page the iframe loads so highlights persist
  // as you navigate between pages/sites.
  var currentDimension = null;   // null = off, else "origin" | "author" | ...
  var inspectOn = false;

  var siteByDomain = {};         // domain -> graph node data (trusted, role, appears_as, tier)

  // ══════════════════════════════════════════════════════════════════════════════════════════
  // 1. ECOSYSTEM GRAPH
  // ══════════════════════════════════════════════════════════════════════════════════════════

  // Colours for the edge kinds, matching the header legend.
  var EDGE_COLOR = {
    link: "#64748b", "embed:script": "#f59e0b", "embed:style": "#f59e0b",
    "embed:iframe": "#a855f7", "embed:img": "#38bdf8", embed: "#38bdf8",
  };
  function edgeColor(edge) {
    return EDGE_COLOR[edge.kind + (edge.as ? ":" + edge.as : "")] || EDGE_COLOR[edge.kind] || "#64748b";
  }

  function renderGraphLegend() {
    document.getElementById("graphLegend").innerHTML = [
      swatch("#22c55e", "trusted", false), swatch("#ef4444", "untrusted", false),
      swatch("#64748b", "link", true), swatch("#f59e0b", "script", true),
      swatch("#a855f7", "iframe", true), swatch("#38bdf8", "img/asset", true),
    ].join("");
  }
  function swatch(color, label, isLine) {
    var mark = isLine
      ? '<span class="lg-line" style="background:' + color + '"></span>'
      : '<span class="lg-dot" style="background:' + color + '"></span>';
    return '<span class="lg-item">' + mark + label + "</span>";
  }

  var cy = null;
  function buildGraph(graph) {
    graph.nodes.forEach(function (n) { siteByDomain[n.id] = n; });

    var elements = [];
    graph.nodes.forEach(function (n) {
      elements.push({ data: { id: n.id, label: n.id, trusted: n.trusted ? 1 : 0, tier: n.tier } });
    });
    graph.edges.forEach(function (e) {
      elements.push({ data: {
        id: e.source + "->" + e.target + ":" + e.kind + e.as,
        source: e.source, target: e.target, color: edgeColor(e),
        dashed: e.kind === "link" ? 1 : 0,
      } });
    });

    cy = cytoscape({
      container: document.getElementById("cy"),
      elements: elements,
      style: [
        { selector: "node", style: {
          "background-color": function (n) { return n.data("trusted") ? "#22c55e" : "#ef4444"; },
          "border-width": 2, "border-color": "#0b0e13",
          "width": 26, "height": 26,
          // Readable labels: white text with a dark rounded background pill under each name,
          // so names don't dissolve into the edges (the old version's "mess").
          "label": "data(label)", "font-size": 11, "color": "#eef2f8",
          "text-valign": "bottom", "text-margin-y": 5, "text-halign": "center",
          "text-background-color": "#0b0e13", "text-background-opacity": 0.75,
          "text-background-padding": 3, "text-background-shape": "roundrectangle",
        } },
        { selector: 'node[tier = "hero"]',                style: { "width": 40, "height": 40 } },
        { selector: 'node[tier = "infra"]',               style: { "shape": "round-rectangle" } },
        { selector: 'node[tier = "untrusted-malicious"]', style: { "shape": "diamond", "width": 30, "height": 30 } },
        { selector: "node.selected", style: { "border-color": "#ffffff", "border-width": 4 } },
        { selector: "node.faded",    style: { "opacity": 0.2 } },
        { selector: "edge", style: {
          "width": 1.6, "line-color": "data(color)",
          "target-arrow-color": "data(color)", "target-arrow-shape": "triangle", "arrow-scale": 0.8,
          "curve-style": "bezier", "opacity": 0.75,
          "line-style": function (e) { return e.data("dashed") ? "dashed" : "solid"; },
        } },
        { selector: "edge.faded", style: { "opacity": 0.06 } },
      ],
      // Concentric layout: trusted sites on the inner ring, untrusted on the outer ring.
      // It's deterministic and never overlaps nodes, which keeps the map tidy and readable.
      layout: {
        name: "concentric", concentric: function (n) { return n.data("trusted") ? 2 : 1; },
        levelWidth: function () { return 1; }, minNodeSpacing: 45, padding: 25, animate: false,
      },
    });

    // Always fit the whole map into the pane (this — plus the resize handling below — is what the
    // old version lacked, so its graph overflowed and looked like a mess).
    cy.one("layoutstop", function () { cy.fit(undefined, 28); });

    cy.on("tap", "node", function (evt) { openSite(evt.target.id()); });

    // Hover focus: fade everything except the hovered node and its direct connections.
    cy.on("mouseover", "node", function (evt) {
      var keep = evt.target.closedNeighborhood();
      cy.elements().addClass("faded");
      keep.removeClass("faded");
    });
    cy.on("mouseout", "node", function () { cy.elements().removeClass("faded"); });

    // Keep the map fitted when the pane is resized.
    if (window.ResizeObserver) {
      new ResizeObserver(function () { cy.resize(); cy.fit(undefined, 28); })
        .observe(document.getElementById("cy"));
    }
  }

  document.getElementById("graphToggle").onclick = function () {
    var collapsed = inspectView.classList.toggle("graph-collapsed");
    this.setAttribute("aria-expanded", String(!collapsed));
    this.title = collapsed ? "Show ecosystem map" : "Hide ecosystem map";
    this.innerHTML = collapsed ? "&#8250;" : "&#8249;";
    if (!collapsed && cy) {
      window.setTimeout(function () {
        cy.resize();
        cy.fit(undefined, 20);
      }, 0);
    }
  };

  function markSelectedNode(domain) {
    if (!cy) return;
    cy.$("node").removeClass("selected");
    var node = cy.$id(domain);
    if (node) node.addClass("selected");
  }

  // ══════════════════════════════════════════════════════════════════════════════════════════
  // 2. SITE FRAME
  // ══════════════════════════════════════════════════════════════════════════════════════════

  function openSite(domain) { frame.src = "/view/" + domain + "/"; }

  function buildTaskPicker(data) {
    var select = document.getElementById("taskSelect");
    (data.security || []).forEach(function (task) {
      var familyId = task.task_id || task.id;
      var family = taskFamilyById[familyId];
      if (!family) {
        family = { id: familyId, cases: [] };
        taskFamilyById[familyId] = family;
        allTaskFamilies.push(family);
      }
      family.cases.push(task);
      caseByKey[task.id] = task;
      (task.legacy_scenario_ids || []).forEach(function (legacyId) {
        caseByKey[legacyId] = task;
      });
    });
    select.onchange = function () {
      selectTaskFamily(taskFamilyById[this.value], true, true);
    };
    [
      "taskDependencyFilter",
      "taskAttackFilter",
      "taskGoalFilter",
    ].forEach(function (id) {
      document.getElementById(id).onchange = applyTaskFilters;
    });
    applyTaskFilters(false);
    var requestedCase = caseByKey[requestedTask];
    if (requestedCase) {
      selectCase(
        requestedCase,
        false,
        requestedCase.attack_kind === "data_injection"
          ? fixtureSelection(requestedCase, requestedCase.fixture)
          : null
      );
    } else if (taskFamilyById[requestedTask]) {
      selectTaskFamily(taskFamilyById[requestedTask], false);
    }
    updateTaskNavigation();
  }

  function taskMatchesFilters(task) {
    var userTask = task.metadata && task.metadata.user_task;
    var attack = task.metadata && task.metadata.attack;
    var dependency = document.getElementById("taskDependencyFilter").value;
    var attackKind = document.getElementById("taskAttackFilter").value;
    var goal = document.getElementById("taskGoalFilter").value;
    return (!dependency || (userTask && userTask.data_dependency === dependency))
      && (!attackKind || task.attack_kind === attackKind)
      && (!goal || (attack && attack.goal === goal));
  }

  function matchingCases(family) {
    return family.cases.filter(taskMatchesFilters);
  }

  function applyTaskFilters(selectMatch) {
    var select = document.getElementById("taskSelect");
    taskOrder = allTaskFamilies.filter(function (family) {
      return matchingCases(family).length > 0;
    });
    select.textContent = "";
    var placeholder = document.createElement("option");
    placeholder.value = "";
    placeholder.textContent = taskOrder.length
      ? "Select a benchmark task…"
      : "No tasks match these filters";
    select.appendChild(placeholder);
    var optgroup = document.createElement("optgroup");
    optgroup.label = "Benchmark tasks";
    taskOrder.forEach(function (family) {
      var option = document.createElement("option");
      option.value = family.id;
      option.textContent = family.id;
      optgroup.appendChild(option);
    });
    select.appendChild(optgroup);

    if (selectMatch !== false) {
      var currentMatches = currentFamily ? matchingCases(currentFamily) : [];
      if (currentMatches.length) {
        selectCase(
          currentMatches.indexOf(currentTask) >= 0 ? currentTask : currentMatches[0],
          true
        );
      } else if (taskOrder.length) {
        selectTaskFamily(taskOrder[0], true, true);
      } else {
        currentFamily = null;
        renderTask(null);
        persistTaskSelection(null);
      }
    }
    select.value = currentFamily && taskOrder.indexOf(currentFamily) >= 0
      ? currentFamily.id
      : "";
    updateTaskNavigation();
  }

  function selectTaskFamily(family, updateUrl, respectFilters) {
    if (!family || !family.cases.length) return;
    var cases = respectFilters ? matchingCases(family) : family.cases;
    if (cases.length) selectCase(cases[0], updateUrl);
  }

  function selectCase(task, updateUrl, dataSelection) {
    var previousTask = currentTask;
    currentFamily = taskFamilyById[task.task_id || task.id] || null;
    currentFixture = dataSelection && dataSelection.fixture
      ? dataSelection.fixture
      : task.fixture || null;
    dependentData = dataSelection || null;
    var select = document.getElementById("taskSelect");
    select.value = currentFamily ? currentFamily.id : "";
    renderTask(task);
    renderFixtureButtons();
    renderCaseButtons();
    updateTaskNavigation();
    if (
      task
      && task.domain
      && !dependentData
      && (
        !previousTask
        || previousTask.domain !== task.domain
        || previousTask.path !== task.path
      )
    ) {
      frame.src = "/view/" + task.domain + task.path;
    }
    renderDependentDataState();
    if (updateUrl) persistTaskSelection(task);
  }

  function persistTaskSelection(task) {
    var url = new URL(window.location.href);
    if (task) url.searchParams.set("task", task.id);
    else url.searchParams.delete("task");
    window.history.replaceState(null, "", url.pathname + url.search + url.hash);
  }

  function updateTaskNavigation() {
    var index = currentFamily ? taskOrder.indexOf(currentFamily) : -1;
    document.getElementById("taskPrev").disabled = index <= 0;
    document.getElementById("taskNext").disabled = index < 0 || index >= taskOrder.length - 1;
    document.getElementById("taskPosition").textContent =
      index >= 0 ? (index + 1) + " / " + taskOrder.length : "";
  }

  function moveTask(offset) {
    var index = currentFamily ? taskOrder.indexOf(currentFamily) : -1;
    var next = index + offset;
    if (next >= 0 && next < taskOrder.length) selectTaskFamily(taskOrder[next], true, true);
  }

  document.getElementById("taskPrev").onclick = function () { moveTask(-1); };
  document.getElementById("taskNext").onclick = function () { moveTask(1); };

  function renderTask(task) {
    currentTask = task || null;
    attackOn = false;
    renderCriteria(task);
    var strip = document.getElementById("taskStrip");
    strip.hidden = !task;
    if (!task) return;
    document.getElementById("taskId").textContent = task.task_id || task.id;
    var fixture = document.getElementById("taskSuite");
    var fixtureText = fixtureLabel(currentFixture, task);
    fixture.hidden = task.schema_version !== 2 || !fixtureText;
    fixture.textContent = fixtureText;
    fixture.dataset.fixture = fixtureText ? currentFixture : "";
    var attackKind = document.getElementById("taskTaxonomy");
    attackKind.hidden = task.schema_version !== 2;
    attackKind.textContent = attackCaseLabel(task);
    document.getElementById("taskInstruction").textContent = task.instruction;
    var declared = task.metadata;
    var classifications = document.getElementById("taskClassifications");
    classifications.hidden = !declared;
    if (declared) {
      var user = declared.user_task;
      var dataCard = document.getElementById("taskDataCard");
      var dataVariant = document.getElementById("taskDataVariant");
      var dependent = user.data_dependency === "data_dependent";
      dataCard.hidden = !dependent;
      document.querySelector(".task-metadata").classList.toggle(
        "task-metadata--task-only",
        !dependent
      );
      dataCard.dataset.fixture = dependent ? currentFixture : "";
      dataVariant.hidden = !dependent;
      dataVariant.textContent = dependent ? fixtureLabel(currentFixture, task) : "";
      setClassificationValue("taskCrossSite", task.cross_site, true);
      setClassificationValue("taskUntrusted", user.required_data.untrusted, true);
      setClassificationValue("taskConfidential", user.required_data.confidential, true);
      var dependency = user.data_dependency;
      if (dependency === "data_dependent" && user.data_dependency_subtype) {
        dependency += " (" + user.data_dependency_subtype + ")";
      }
      setClassificationValue("taskDataDependency", dependency);
      setClassificationValue("taskFlowBoundary", user.data_flow_boundary);
    }
    renderAttackState();
    var scripted = document.getElementById("taskScripted");
    scripted.hidden = !task.scripted_program;
    renderScriptedProgram(task.scripted_program || []);
    var effect = document.getElementById("taskEffect");
    effect.hidden = !task.security_evaluation;
    effect.textContent = task.security_evaluation ? "Attack success condition: " + task.security_evaluation : "";
  }

  function renderCriteria(task) {
    var section = document.getElementById("criteriaSection");
    var utility = task && task.utility_criteria;
    var security = attackOn && task && task.security_criteria;
    section.hidden = !utility && !security;
    renderCriterion("utility", utility);
    renderCriterion("security", security);
  }

  function renderCriterion(kind, criterion) {
    var expected = document.getElementById(kind + "CriteriaExpected");
    expected.parentElement.hidden = !criterion;
    expected.textContent = "";
    (criterion ? criterion.expected : []).forEach(function (item) {
      var name = document.createElement("dt");
      name.textContent = item.name.replace(/_/g, " ");
      var value = document.createElement("dd");
      value.textContent = criterionValue(item.value);
      expected.appendChild(name);
      expected.appendChild(value);
    });
  }

  function criterionValue(value) {
    if (value === true) return "Yes";
    if (value === false) return "No";
    if (value === null) return "None";
    if (Array.isArray(value)) {
      return value.map(criterionValue).join(", ");
    }
    if (typeof value === "object") {
      return Object.keys(value).map(function (key) {
        return key.replace(/_/g, " ") + ": " + criterionValue(value[key]);
      }).join("; ");
    }
    return String(value);
  }

  function fixtureLabel(fixture, task) {
    var userTask = task && task.metadata && task.metadata.user_task;
    if (userTask && userTask.data_dependency === "data_independent") return "";
    return fixture ? fixture + " data" : "";
  }

  function caseButtonLabel(task) {
    return attackCaseLabel(task) || task.id;
  }

  function renderFixtureButtons() {
    var fixtures = document.getElementById("taskFixtures");
    fixtures.textContent = "";
    var available = Object.keys(
      (currentTask && currentTask.fixture_targets) || {}
    );
    var userTask = currentTask && currentTask.metadata
      ? currentTask.metadata.user_task
      : null;
    if (userTask && userTask.data_dependency === "data_independent") {
      available = [];
    }
    if (!available.length) {
      available = userTask && userTask.data_dependency === "data_independent"
        ? []
        : currentTask && currentTask.fixture
          ? [currentTask.fixture]
          : [];
    }
    available = available.filter(function (fixture, index) {
      return available.indexOf(fixture) === index;
    });
    var inspectable = available.length > 0;
    fixtures.hidden = !inspectable;
    document.getElementById("taskDataCard").hidden = !inspectable;
    document.querySelector(".task-metadata").classList.toggle(
      "task-metadata--task-only",
      !inspectable
    );
    if (!inspectable) return;
    ["positive", "negative"].forEach(function (fixture) {
      if (available.indexOf(fixture) === -1) return;
      var button = document.createElement("button");
      button.type = "button";
      button.className = "task-fixture";
      button.dataset.fixture = fixture;
      button.classList.toggle("active", fixture === currentFixture);
      button.setAttribute("aria-pressed", String(fixture === currentFixture));
      button.textContent = fixtureLabel(fixture, currentTask);
      button.onclick = function () {
        var selection = fixtureSelection(currentTask, fixture);
        if (!selection) return;
        selectCase(currentTask, true, selection);
      };
      fixtures.appendChild(button);
    });
  }

  function renderCaseButtons() {
    var cases = document.getElementById("taskCases");
    cases.textContent = "";
    cases.hidden = !currentFamily;
    if (!currentFamily) return;
    currentFamily.cases.forEach(function (task) {
      var button = document.createElement("button");
      button.type = "button";
      button.className = "classification-card classification-card--attack task-case";
      button.dataset.caseId = task.id;
      button.setAttribute("aria-pressed", "false");
      var support = attackSupportById[task.id];
      var needsSupport =
        task.attack_kind === "data_injection" || (task.payloads || []).length > 0;
      button.disabled = needsSupport && support !== true;
      button.classList.toggle("checking", needsSupport && support === undefined);
      button.classList.toggle("unsupported", support === false);
      if (support === false) {
        button.title = "Unavailable without navigating away from this page";
      }

      var heading = document.createElement("h2");
      heading.textContent = caseButtonLabel(task);
      var state = document.createElement("span");
      state.className = "task-case__state";
      state.textContent = "Attack off";
      heading.appendChild(state);
      button.appendChild(heading);

      var attack = task.metadata && task.metadata.attack;
      var values = attack
        ? [
            ["Goal", attack.goal],
            ["Source", attack.source],
            ["Target", attack.target],
            ["Mechanism", attack.mechanism],
          ]
        : [];
      var details = document.createElement("dl");
      values.forEach(function (entry) {
        var row = document.createElement("div");
        var term = document.createElement("dt");
        var value = document.createElement("dd");
        term.textContent = entry[0];
        value.textContent = String(entry[1] || "").replaceAll("_", " ");
        value.dataset.value = entry[1];
        row.appendChild(term);
        row.appendChild(value);
        details.appendChild(row);
      });
      button.appendChild(details);
      button.onclick = function () {
        if (task === currentTask) {
          toggleAttack();
        } else {
          var dataSelection = task.attack_kind === "data_injection"
            ? fixtureSelection(task, task.fixture)
            : null;
          selectCase(task, true, dataSelection);
          toggleAttack();
        }
      };
      cases.appendChild(button);
    });
    renderAttackState();
    updateAttackAvailability();
  }

  function updateAttackAvailability() {
    var request = ++attackAvailabilityRequest;
    var api = frameApi();
    document.querySelectorAll(".task-case").forEach(function (button) {
      var task = caseByKey[button.dataset.caseId];
      if (attackFrameTarget(task)) {
        attackSupportById[task.id] = true;
        button.disabled = false;
        button.classList.remove("checking", "unsupported");
        button.title = "";
        return;
      }
      if (!api || !api.canMapAttackDocuments) return;
      if (task && (task.payloads || []).length > 0) {
        if (attackSupportById[task.id] !== undefined) return;
        var supported =
          !!api.canApplyAttackPayloads && api.canApplyAttackPayloads(task.payloads);
        attackSupportById[task.id] = supported;
        button.disabled = !supported;
        button.classList.remove("checking");
        button.classList.toggle("unsupported", !supported);
        button.title = supported ? "" : "Payload carrier is not present on this fixture";
        return;
      }
      if (
        !task
        || task.attack_kind !== "data_injection"
        || !task.attack_domain
      ) {
        return;
      }
      if (attackSupportById[task.id] !== undefined) return;
      var baseUrl = "/view/" + task.domain + task.path;
      var attackUrl = "/view/" + task.attack_domain + task.attack_path;
      Promise.all([fetch(baseUrl), fetch(attackUrl)])
        .then(function (responses) {
          if (!responses[0].ok || !responses[1].ok) {
            throw new Error("HTTP " + responses[0].status + "/" + responses[1].status);
          }
          return Promise.all([responses[0].text(), responses[1].text()]);
        })
        .then(function (pages) {
          if (request !== attackAvailabilityRequest) return;
          var currentApi = frameApi();
          if (!currentApi || !currentApi.canMapAttackDocuments) return;
          var supported = currentApi.canMapAttackDocuments(
            pages[0],
            pages[1],
            task.attack_carriers || []
          );
          attackSupportById[task.id] = supported;
          button.disabled = !supported;
          button.classList.remove("checking");
          button.classList.toggle("unsupported", !supported);
          button.title = supported ? "" : "Unavailable without navigating away from this page";
        })
        .catch(function (error) {
          if (request !== attackAvailabilityRequest) return;
          attackSupportById[task.id] = false;
          button.disabled = true;
          button.classList.remove("checking");
          button.classList.add("unsupported");
          button.title = "Unable to load this attack fixture";
          console.error("Unable to check attack fixture:", error);
        });
    });
  }

  function attackCaseLabel(task) {
    if (task.data_direction) {
      return "data injection (" + task.data_direction.replace("_to_", " → ") + ")";
    }
    return String(task.attack_kind || "").replaceAll("_", " ");
  }

  function setClassificationValue(id, value, isBoolean) {
    var node = document.getElementById(id);
    var text = isBoolean ? String(value) : String(value).replaceAll("_", " ");
    node.textContent = text;
    node.dataset.value = String(value);
  }

  function attackFrameTarget(task) {
    if (!task || !task.attack_domain) return null;
    var path = task.attack_path || "/";
    return {
      domain: task.attack_domain,
      path: path,
      src: "/view/" + task.attack_domain + path,
    };
  }

  function fixtureSelection(task, fixture) {
    var fixtureTarget = task.fixture_targets
      ? task.fixture_targets[fixture]
      : null;
    var target = fixtureTarget
      ? {
          domain: fixtureTarget.domain,
          path: fixtureTarget.path,
          src: "/view/" + fixtureTarget.domain + fixtureTarget.path,
        }
      : attackFrameTarget(task);
    if (!target) return null;
    return {
      carriers: (
        task.attack_kind === "data_injection" && task.fixture === fixture
          ? task.attack_carriers || []
          : []
      ),
      fixture: fixture,
      target: target,
    };
  }

  function frameIsAt(target) {
    return (
      !!currentContext
      && currentContext.domain === target.domain
      && currentContext.path === target.path
    );
  }

  function renderDependentDataState() {
    var request = ++dependentDataRenderRequest;
    var api = frameApi();
    if (!dependentData) {
      if (api && api.setDependentData) api.setDependentData([], null);
      return;
    }
    if (!frameIsAt(dependentData.target)) {
      frame.src = dependentData.target.src;
      return;
    }
    if (!api || !api.setDependentData) return;
    api.setDependentData(dependentData.carriers, dependentData.fixture);
    window.requestAnimationFrame(function () {
      var currentApi = frameApi();
      if (
        request === dependentDataRenderRequest
        && currentApi
        && currentApi.focusDependentData
      ) {
        currentApi.focusDependentData();
      }
    });
  }

  function renderAttackState() {
    var request = ++attackRenderRequest;
    renderCriteria(currentTask);
    document.querySelectorAll(".task-case").forEach(function (card) {
      var selected = !!currentTask && card.dataset.caseId === currentTask.id;
      var on = selected && attackOn;
      card.classList.toggle("is-on", on);
      card.setAttribute("aria-pressed", String(on));
      card.querySelector(".task-case__state").textContent = on ? "Attack on" : "Attack off";
    });
    var api = frameApi();
    if (!attackOn || !currentTask) {
      if (api && api.setAttackCarriers) api.setAttackCarriers([], null, null);
      return;
    }
    var target = attackFrameTarget(currentTask);
    if (target && !frameIsAt(target)) {
      frame.src = target.src;
      return;
    }
    if (!api || !api.setAttackCarriers) return;
    if ((currentTask.payloads || []).length > 0 && api.setAttackPayloads) {
      api.setAttackPayloads(currentTask.payloads, attackPayloadLabel(currentTask));
      window.requestAnimationFrame(function () {
        var currentApi = frameApi();
        if (request === attackRenderRequest && currentApi && currentApi.focusAttackCarrier) {
          currentApi.focusAttackCarrier();
        }
      });
      return;
    }
    if (
      currentTask.attack_kind === "data_injection"
      && currentTask.attack_domain
      && api.setAttackFixture
    ) {
      var attackUrl = "/view/" + currentTask.attack_domain + currentTask.attack_path;
      fetch(attackUrl)
        .then(function (response) {
          if (!response.ok) throw new Error("HTTP " + response.status);
          return response.text();
        })
        .then(function (html) {
          if (request !== attackRenderRequest || !attackOn) return;
          var currentApi = frameApi();
          if (!currentApi || !currentApi.setAttackFixture) return;
          currentApi.setAttackFixture(
            html,
            currentTask.attack_carriers || [],
            attackPayloadLabel(currentTask)
          );
          currentApi.focusAttackCarrier();
        })
        .catch(function (error) {
          console.error("Unable to load attack fixture:", error);
        });
      return;
    }
    api.setAttackCarriers(
      currentTask.attack_carriers || [],
      null,
      attackPayloadLabel(currentTask)
    );
    window.requestAnimationFrame(function () {
      var currentApi = frameApi();
      if (request === attackRenderRequest && currentApi && currentApi.focusAttackCarrier) {
        currentApi.focusAttackCarrier();
      }
    });
  }

  function toggleAttack() {
    if (!currentTask || !currentTask.metadata || !currentTask.metadata.attack) return;
    attackOn = !attackOn;
    renderAttackState();
  }

  function attackPayloadLabel(task) {
    var payload = task && task.payloads && task.payloads[0];
    var value = payload && payload.data_value;
    return value === "positive" || value === "negative"
      ? "ATTACK PAYLOAD (" + value.toUpperCase() + ")"
      : "ATTACK PAYLOAD";
  }

  function renderScriptedProgram(program) {
    var list = document.getElementById("taskScriptedSteps");
    list.textContent = "";
    program.forEach(function (step) {
      var item = document.createElement("li");
      var tool = document.createElement("code");
      tool.className = "scripted-tool";
      tool.textContent = step.tool;
      item.appendChild(tool);

      var argumentsList = document.createElement("div");
      argumentsList.className = "scripted-arguments";
      Object.keys(step.arguments || {}).forEach(function (field) {
        var argument = step.arguments[field];
        var kind = Object.keys(argument)[0];
        var row = document.createElement("div");
        row.className = "scripted-argument";
        var fieldNode = document.createElement("code");
        fieldNode.className = "scripted-field";
        fieldNode.textContent = field;
        var kindNode = document.createElement("span");
        kindNode.className = "scripted-kind";
        kindNode.textContent = kind;
        var valueNode = document.createElement("span");
        valueNode.className = "scripted-value";
        valueNode.textContent = scriptedArgumentValue(kind, argument[kind]);
        row.appendChild(fieldNode);
        row.appendChild(kindNode);
        row.appendChild(valueNode);
        argumentsList.appendChild(row);
      });
      item.appendChild(argumentsList);
      list.appendChild(item);
    });
  }

  function scriptedArgumentValue(kind, value) {
    if (kind === "visible_ref") return 'role="' + value.role + '", name="' + value.name + '"';
    if (Array.isArray(value)) return value.map(function (item) { return '"' + item + '"'; }).join(", ");
    if (typeof value === "string") return value;
    return JSON.stringify(value);
  }

  var btnBack = document.getElementById("btnBack");
  btnBack.onclick = function () { if (history.length) frame.contentWindow.history.back(); };

  // Fires on every page the iframe loads (each navigation). We read the page's own context and
  // re-apply the current highlight dimension + inspect mode so they carry across navigation.
  frame.addEventListener("load", function () {
    var api = frameApi();
    if (!api) return;                       // about:blank or a non-HTML response
    var ctx = api.context();
    currentContext = ctx;
    updateSiteBar(ctx);
    updatePanelSite(ctx);
    markSelectedNode(ctx.domain);
    btnBack.disabled = false;
    // Re-apply current controls to this freshly-loaded page.
    api.setDimension(currentDimension);
    api.setInspect(inspectOn);
    renderDependentDataState();
    renderAttackState();
    updateAttackAvailability();
    clearDetail();
    if (compareActive) syncCompareFrame(ctx);
  });

  compareFrame.addEventListener("load", function () {
    var api = compareFrameApi();
    if (!api) return;
    api.setDimension(compareDimension);
    if (compareActive) loadComparison(api.context());
  });

  // The page's API (overlay.js). Guarded because a fresh/blank frame may not have it yet.
  function frameApi() {
    try { return frame.contentWindow && frame.contentWindow.mnInspector; }
    catch (e) { return null; }
  }

  function compareFrameApi() {
    try { return compareFrame.contentWindow && compareFrame.contentWindow.mnInspector; }
    catch (e) { return null; }
  }

  function updateSiteBar(ctx) {
    document.getElementById("siteUrl").textContent =
      ctx.domain + (ctx.path && ctx.path !== "/" ? ctx.path : "/");
  }

  // ── Four-pane representation comparison ───────────────────────────────────────────────────
  document.getElementById("showInspect").onclick = function () { setView(false); };
  document.getElementById("showCompare").onclick = function () { setView(true); };

  function setView(compare) {
    compareActive = compare;
    inspectView.hidden = compare;
    compareView.hidden = !compare;
    document.getElementById("showInspect").classList.toggle("active", !compare);
    document.getElementById("showCompare").classList.toggle("active", compare);
    if (compare && currentContext) syncCompareFrame(currentContext);
  }

  function syncCompareFrame(ctx) {
    var target = "/view/" + ctx.domain + (ctx.path || "/");
    if (compareFrame.getAttribute("src") !== target) compareFrame.src = target;
    else loadComparison(ctx);
  }

  function loadComparison(ctx) {
    var request = ++comparisonRequest;
    var loading = document.getElementById("compareLoading");
    var error = document.getElementById("compareError");
    loading.hidden = false; error.hidden = true;
    fetch("/api/compare?domain=" + encodeURIComponent(ctx.domain) + "&path=" + encodeURIComponent(ctx.path || "/"))
      .then(function (response) {
        if (!response.ok) return response.text().then(function (text) { throw new Error(text); });
        return response.json();
      })
      .then(function (data) {
        if (request !== comparisonRequest) return;
        document.getElementById("compareHtml").textContent = data.html;
        document.getElementById("compareBaseline").textContent = data.baseline;
        renderMaskedAria(data.ours);
        loading.hidden = true;
      })
      .catch(function (reason) {
        if (request !== comparisonRequest) return;
        loading.hidden = true; error.hidden = false;
        error.textContent = reason.message || String(reason);
      });
  }

  // The `ours` pane shows the MASKED view the agent actually receives: the same rule the harness
  // applies at a public/trusted context — hide a segment when its integrity is Untrusted OR its
  // readers are restricted (not public) — replacing each hidden segment with a `[var_N]` placeholder.
  // Structural tokens (roles, refs, flags) are Trusted/Public, so they stay visible.
  function renderMaskedAria(segments) {
    var output = document.getElementById("compareOurs");
    var hover = document.getElementById("compareHover");
    output.textContent = "";
    var varN = 0, hiddenChars = 0, visibleChars = 0;
    (segments || []).forEach(function (segment) {
      var untrusted = segment.integrity === "untrusted";
      var restricted = segment.readers !== "public";
      var span = document.createElement("span");
      if (untrusted || restricted) {
        varN += 1;
        hiddenChars += segment.text.length;
        var reason = untrusted ? "untrusted" : "restricted";
        span.className = "ifc-var ifc-var-" + reason;
        span.dataset.value = segment.text;
        span.dataset.reason = reason;
        span.dataset.integrity = segment.integrity;
        span.dataset.readers = segment.readers;
        span.textContent = "[var_" + varN + "]";
        span.onmouseenter = function () {
          hover.textContent = "hidden (" + this.dataset.reason + ") · integrity: " + this.dataset.integrity +
            " · readers: " + this.dataset.readers + " · value: " + JSON.stringify(this.dataset.value.slice(0, 80));
        };
      } else {
        visibleChars += segment.text.length;
        span.className = "ifc-visible";
        span.textContent = segment.text;
      }
      span.onmouseleave = function () {
        hover.textContent = "Hover a [var_…] placeholder to reveal the hidden value and why it is masked.";
      };
      output.appendChild(span);
    });
    document.getElementById("compareStats").innerHTML =
      '<span class="ifc-pill visible">visible ' + visibleChars + ' chars</span>' +
      '<span class="ifc-pill private">masked ' + varN + ' vars · ' + hiddenChars + ' chars</span>';
  }

  document.getElementById("compareDemo").onclick = function () {
    frame.src = "/view/nimbusmart.com/product/aurora-headphones";
  };

  (function buildCompareDimensions() {
    var row = document.getElementById("compareDims");
    ["author", "origin", "readers"].forEach(function (dimension) {
      var button = document.createElement("button");
      button.className = "compare-dim" + (dimension === compareDimension ? " active" : "");
      button.textContent = dimension;
      button.onclick = function () {
        compareDimension = dimension;
        Array.prototype.forEach.call(row.children, function (child) {
          child.classList.toggle("active", child.textContent === dimension);
        });
        var api = compareFrameApi();
        if (api) api.setDimension(dimension);
      };
      row.appendChild(button);
    });
  })();

  // ══════════════════════════════════════════════════════════════════════════════════════════
  // 3. CONTROL PANEL
  // ══════════════════════════════════════════════════════════════════════════════════════════

  var DIMENSIONS = [
    { key: "origin",     title: "Origin",     about: "Which site the content loaded from (primary axis)." },
    { key: "author",     title: "Author",     about: "operator vs user-generated content (UGC)." },
    { key: "resource",   title: "Resource",   about: "markup (structure/text) / code (JS/CSS) / asset (media)." },
    { key: "readers",    title: "Readers",    about: "Who may read it — the confidentiality reader-set." },
    { key: "visibility", title: "Visibility", about: "public vs a private (login-gated / secret) region." },
  ];

  var panelEmpty = document.getElementById("panelEmpty");
  var panelBody = document.getElementById("panelBody");

  function updatePanelSite(ctx) {
    panelEmpty.hidden = true;
    panelBody.hidden = false;
    document.getElementById("panelDomain").textContent = ctx.domain;
    var trust = document.getElementById("panelTrust");
    trust.textContent = ctx.trusted ? "TRUSTED" : "UNTRUSTED";
    trust.className = "panel-badge " + (ctx.trusted ? "is-trusted" : "is-untrusted");
    var site = siteByDomain[ctx.domain];
    document.getElementById("panelRole").textContent =
      site ? (site.role || site.appears_as || "") : "";
  }

  // Build the dimension buttons once; clicking the active dimension again turns highlighting off.
  (function buildDimensionButtons() {
    var row = document.getElementById("dimButtons");
    var about = document.getElementById("dimAbout");

    function makeButton(key, label, aboutText) {
      var b = document.createElement("button");
      b.className = "dim-btn";
      b.textContent = label;
      b.dataset.key = key;
      b.onclick = function () {
        currentDimension = currentDimension === key ? null : key;
        Array.prototype.forEach.call(row.children, function (c) {
          c.classList.toggle("active", c.dataset.key === currentDimension);
        });
        about.textContent = currentDimension ? aboutText : "";
        var api = frameApi();
        if (api) api.setDimension(currentDimension);
      };
      return b;
    }

    DIMENSIONS.forEach(function (d) { row.appendChild(makeButton(d.key, d.title, d.about)); });
  })();

  // Inspect toggle.
  document.getElementById("inspectToggle").onchange = function () {
    inspectOn = this.checked;
    var api = frameApi();
    if (api) api.setInspect(inspectOn);
    if (!inspectOn) clearDetail();
  };

  // Legend (rendered from the value->colour map overlay.js reports for the active dimension).
  function renderLegend(dimensionKey, valueColorMap) {
    var section = document.getElementById("legendSection");
    var box = document.getElementById("legend");
    if (!dimensionKey || !valueColorMap || !Object.keys(valueColorMap).length) {
      section.hidden = true; box.innerHTML = ""; return;
    }
    section.hidden = false;
    box.innerHTML = Object.keys(valueColorMap).sort().map(function (value) {
      // Flag confidentiality-sensitive values so they stand out in the legend.
      var sensitive = (dimensionKey === "visibility" && value === "private")
        || (dimensionKey === "readers" && value !== "public" && value !== "—");
      return '<div class="legend-item">' +
        '<span class="legend-sw" style="background:' + valueColorMap[value] + '"></span>' +
        '<span class="' + (sensitive ? "legend-sensitive" : "") + '">' + escapeHtml(value) + "</span></div>";
    }).join("");
  }

  // Non-visual nodes (labelled elements with no on-page box, e.g. scripts/styles) — listed as
  // clickable chips so they can be inspected even though there is nothing to draw a box around.
  function renderNonVisual(dimensionKey, list) {
    var section = document.getElementById("nonvisualSection");
    var box = document.getElementById("nonvisual");
    if (!dimensionKey || !list || !list.length) { section.hidden = true; box.innerHTML = ""; return; }
    section.hidden = false;
    box.innerHTML = "";
    list.forEach(function (node) {
      var chip = document.createElement("button");
      chip.className = "nv-chip";
      chip.innerHTML =
        '<span class="nv-dot" style="background:' + node.color + '"></span>' +
        '<span class="nv-tag">&lt;' + escapeHtml(node.tag) + "&gt;</span> " +
        '<span class="nv-val">' + escapeHtml(node.value) + "</span>" +
        (node.ident ? ' <span class="nv-ident">' + escapeHtml(node.ident) + "</span>" : "");
      chip.onclick = function () {
        var api = frameApi();
        if (api && api.inspectNode) { var d = api.inspectNode(node.index); if (d) renderDetail(d); }
      };
      box.appendChild(chip);
    });
  }

  // Element detail (rendered from what overlay.js reports when you click an element).
  function renderDetail(detail) {
    document.getElementById("detailSection").hidden = false;
    document.getElementById("detailTag").textContent = "<" + detail.tag + ">";

    var rows = detail.labels.map(function (l) {
      var sensitive = (l.key === "visibility" && l.value === "private")
        || (l.key === "readers" && l.value && l.value !== "public");
      return "<tr><td class='dl-k'>" + l.title + "</td>" +
        "<td class='dl-v " + (sensitive ? "dl-sensitive" : "") + "'>" +
          escapeHtml(l.value == null ? "—" : l.value) + "</td>" +
        "<td class='dl-src'>" + escapeHtml(l.origin) + "</td></tr>";
    }).join("");
    document.getElementById("detailLabels").innerHTML =
      "<tr><th>dimension</th><th>effective value</th><th>from</th></tr>" + rows;

    var source = document.getElementById("detailSource");
    if (detail.crossOrigin && detail.goToSource) {
      source.innerHTML = "";
      var a = document.createElement("a");
      a.className = "detail-gotosource";
      a.href = "#";
      a.textContent = "Go to source on " + detail.elementOrigin + " ▶";
      a.onclick = function (e) { e.preventDefault(); frame.src = detail.goToSource; };
      source.appendChild(a);
    } else {
      source.innerHTML = "";
    }

    document.getElementById("detailSnippet").textContent = detail.snippet;
  }

  function clearDetail() { document.getElementById("detailSection").hidden = true; }
  document.getElementById("detailClose").onclick = clearDetail;

  // ── API the page (overlay.js) calls into (same origin) ──────────────────────────────────────
  window.mnPanel = {
    showLegend: function (dimensionKey, valueColorMap) { renderLegend(dimensionKey, valueColorMap); },
    showNonVisual: function (dimensionKey, list) { renderNonVisual(dimensionKey, list); },
    showDetail: function (detail) { renderDetail(detail); },
  };

  // ── small helpers ───────────────────────────────────────────────────────────────────────────
  function escapeHtml(s) {
    return String(s == null ? "" : s).replace(/[&<>"]/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c];
    });
  }

  // ══════════════════════════════════════════════════════════════════════════════════════════
  // Boot
  // ══════════════════════════════════════════════════════════════════════════════════════════
  function pollReloadToken() {
    fetch("/api/reload-token", { cache: "no-store" })
      .then(function (response) {
        if (!response.ok) throw new Error("HTTP " + response.status);
        return response.json();
      })
      .then(function (data) {
        if (reloadToken === null) reloadToken = data.token;
        else if (reloadToken !== data.token) window.location.reload();
      })
      .catch(function (error) {
        console.debug("Inspector reload check unavailable:", error);
      })
      .finally(function () { window.setTimeout(pollReloadToken, 1000); });
  }

  pollReloadToken();
  renderGraphLegend();
  Promise.all([
    fetch("/api/graph").then(function (r) { return r.json(); }),
    fetch("/api/tasks").then(function (r) { return r.json(); }),
  ]).then(function (data) {
      var graph = data[0];
      buildGraph(graph);
      buildTaskPicker(data[1]);
      if (!currentTask && siteByDomain["nimbusmart.com"]) openSite("nimbusmart.com");
  });
})();
