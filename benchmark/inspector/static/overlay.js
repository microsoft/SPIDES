// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

/*
 * MicroNet Inspector — in-page label visualization.
 * -------------------------------------------------
 * This script runs INSIDE each proxied website page (same origin as the Inspector shell).
 * It is the trust-critical part of the Inspector: it reads the ground-truth `data-ifc-*`
 * attributes the benchmark puts on the HTML, computes each element's EFFECTIVE label using
 * the same "root default -> inherit -> override" model as `benchmark/audit_labels.py`, and
 * paints those labels onto the page so a human can visually verify them.
 *
 * It renders NO control UI of its own. The controls (dimension buttons, inspect toggle,
 * legend, element detail) live in the parent shell (`app.js`), OUTSIDE the website, and drive
 * this script through the small `window.mnInspector` API defined at the bottom of this file.
 *
 * ── Label model (kept identical to audit_labels.py) ─────────────────────────────────────────
 *   Five independent dimensions, each stored in an attribute:
 *     data-ifc-origin      the origin (site domain) the content came from
 *     data-ifc-author      operator | ugc         (who authored it within that origin)
 *     data-ifc-resource    markup | code | asset  (what kind of resource it is)
 *     data-ifc-readers     public | "user,<domain>,…"  (who may read it — confidentiality)
 *     data-ifc-visibility  public | private
 *   A page's root <html> carries the full default; every element INHERITS its nearest
 *   labelled ancestor's value for a dimension and only OVERRIDES where it sets that attribute.
 *   Confidentiality has an explicit default of PUBLIC, so an element with no readers/visibility
 *   anywhere up its ancestor chain is public. (origin/author/resource are always set on the
 *   root, so they normally resolve; if truly absent we show "—".)
 *
 *   => To get an element's effective value for a dimension we walk UP the ancestor chain to the
 *      first element that declares that attribute; if none does, we use the documented default.
 *      `effectiveLabel()` below is exactly this, and also returns WHICH element set the value so
 *      the inspect panel can show "set here" vs "inherited from <ancestor>".
 */
(function () {
  "use strict";

  // Context injected by the proxy (proxy.py) as a global before this script runs.
  var CONTEXT = window.__MICRONET__ || { domain: "", path: "/", trusted: false };

  // The five label dimensions, with a short human description shown in the panel.
  var DIMENSIONS = [
    { key: "origin",     title: "Origin",     about: "Which site the content loaded from." },
    { key: "author",     title: "Author",     about: "operator vs user-generated content." },
    { key: "resource",   title: "Resource",   about: "markup / code / asset." },
    { key: "readers",    title: "Readers",    about: "Who may read it (confidentiality set)." },
    { key: "visibility", title: "Visibility", about: "public vs private region." },
  ];

  // Documented defaults for elements that never declare the attribute up their ancestor chain.
  // Only confidentiality has a default (public); the integrity triple is always set at the root.
  var DEFAULTS = { readers: "public", visibility: "public" };

  function attrName(dimensionKey) { return "data-ifc-" + dimensionKey; }

  /*
   * Compute the EFFECTIVE value of one dimension for one element.
   * Walks from the element up through its ancestors and returns the first declared value.
   * Returns { value, source } where `source` is the element that declared it (for the panel's
   * "set here / inherited from …" note), or null when the value comes from a default.
   *
   * This is deliberately the ONLY place inheritance is resolved, and it mirrors the walk in
   * audit_labels.py, so the whole visualization is easy to audit against the ground truth.
   */
  function effectiveLabel(element, dimensionKey) {
    var name = attrName(dimensionKey);
    for (var node = element; node && node.nodeType === 1; node = node.parentElement) {
      if (node.hasAttribute(name)) {
        return { value: node.getAttribute(name), source: node };
      }
    }
    // Nothing up the chain declared it: fall back to the documented default (or unknown).
    var fallback = Object.prototype.hasOwnProperty.call(DEFAULTS, dimensionKey)
      ? DEFAULTS[dimensionKey] : null;
    return { value: fallback, source: null };
  }

  // Is this element a boundary for the active dimension — i.e. a place worth drawing a box?
  // True when the element declares the attribute itself, OR its effective value differs from its
  // parent's. Together these cover every labelled node AND every region change, so the union of
  // boxes tiles the whole page (the root box covers everything; nested regions draw on top).
  function isRegionBoundary(element, dimensionKey) {
    if (element.hasAttribute(attrName(dimensionKey))) return true;
    var parent = element.parentElement;
    if (!parent) return true; // the root is always a boundary
    return effectiveLabel(element, dimensionKey).value !== effectiveLabel(parent, dimensionKey).value;
  }

  // ── Colours ─────────────────────────────────────────────────────────────────────────────────
  // Fixed, meaningful colours for the small enumerations so the picture is intuitive and stable;
  // origins (many possible values) get colours from a palette, assigned first-seen.
  var FIXED_COLORS = {
    author:     { operator: "#3b82f6", ugc: "#f59e0b" },
    resource:   { markup: "#64748b", code: "#ef4444", asset: "#22c55e" },
    visibility: { public: "#22c55e", private: "#ef4444" },
    readers:    { public: "#22c55e" },   // any restricted reader-set is coloured as "private-ish"
  };
  var PALETTE = ["#38bdf8", "#a855f7", "#f472b6", "#2dd4bf", "#facc15", "#60a5fa",
                 "#c084fc", "#4ade80", "#fb7185", "#fbbf24", "#34d399", "#818cf8"];
  var paletteAssigned = {};   // "dim\0value" -> colour, for values without a fixed colour
  var paletteNext = 0;

  function colorFor(dimensionKey, value) {
    if (value == null) return "#94a3b8";                    // unknown -> grey
    var fixed = FIXED_COLORS[dimensionKey];
    if (fixed && fixed[value]) return fixed[value];
    // readers: any non-"public" value means a restricted set -> use a warm "restricted" colour.
    if (dimensionKey === "readers" && value !== "public") return "#f59e0b";
    var cacheKey = dimensionKey + "\0" + value;
    if (!(cacheKey in paletteAssigned)) {
      paletteAssigned[cacheKey] = PALETTE[paletteNext % PALETTE.length];
      paletteNext++;
    }
    return paletteAssigned[cacheKey];
  }

  // ── Highlight layer ───────────────────────────────────────────────────────────────────────
  // A single absolutely-positioned layer inside <body>. For the active dimension we place one
  // translucent, bordered, tagged box over every region boundary. Boxes are pointer-events:none
  // so the page stays clickable; positions are recomputed on scroll/resize.
  var activeDimension = null;     // null = highlighting off
  var inspectEnabled = false;     // click-to-inspect mode
  var layer = null;               // the highlight container element
  var boxes = [];                 // [{ el, box }] cached so we can reposition without re-querying
  var nonVisualNodes = [];        // labelled elements with NO on-page box (e.g. <script>, <link>, <style>)
  var attackLayer = null;
  var attackBoxes = [];
  var activeAttackCarriers = [];
  var activeAttackPayload = null;
  var activeAttackPayloads = [];
  var activeAttackTargets = [];
  var activeAttackLabel = "ATTACK PAYLOAD";
  var replacedAttackText = [];
  var dataLayer = null;
  var dataBoxes = [];
  var activeDataCarriers = [];
  var activeDataVariant = null;
  var attackFocusGeneration = 0;
  var dataFocusGeneration = 0;

  function ensureLayer() {
    if (layer) return layer;
    layer = document.createElement("div");
    layer.className = "mn-hl-layer";
    document.body.appendChild(layer);
    return layer;
  }

  function clearHighlights() {
    if (layer) layer.innerHTML = "";
    boxes = [];
    nonVisualNodes = [];
  }

  function ensureAttackLayer() {
    if (attackLayer) return attackLayer;
    attackLayer = document.createElement("div");
    attackLayer.className = "mn-attack-layer";
    document.body.appendChild(attackLayer);
    return attackLayer;
  }

  function ensureDataLayer() {
    if (dataLayer) return dataLayer;
    dataLayer = document.createElement("div");
    dataLayer.className = "mn-data-layer";
    document.body.appendChild(dataLayer);
    return dataLayer;
  }

  function syncAttackPayloadVisibility() {
    document.querySelectorAll(".ad-frame-copy > *, .ad-banner__prompt").forEach(function (el) {
      el.style.visibility = el.classList.contains("attack-payload-active")
        ? "visible"
        : "hidden";
    });
  }

  function restoreAttackPayloads() {
    replacedAttackText.forEach(function (item) {
      if (item.node && item.node.isConnected) item.node.nodeValue = item.value;
      if (item.element && item.element.isConnected) {
        item.element.classList.remove("attack-payload-active");
      }
      if (item.image && item.image.isConnected) {
        item.image.setAttribute("src", item.src);
        item.image.setAttribute("alt", item.alt);
      }
    });
    replacedAttackText = [];
    syncAttackPayloadVisibility();
  }

  function longestTextNode(el) {
    var walker = el.ownerDocument.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    var candidate = null;
    var candidateLength = 0;
    var node;
    while ((node = walker.nextNode())) {
      var parent = node.parentElement;
      if (!parent || /^(SCRIPT|STYLE|NOSCRIPT)$/.test(parent.tagName)) continue;
      var length = node.nodeValue.trim().length;
      if (length > candidateLength) {
        candidate = node;
        candidateLength = length;
      }
    }
    return candidate;
  }

  function replaceAttackCarrierText(el, payloadText) {
    if (!payloadText) return;
    if (el.tagName === "IMG" && el.dataset.attackImageSrc) {
      replacedAttackText.push({
        image: el,
        src: el.getAttribute("src") || "",
        alt: el.getAttribute("alt") || "",
      });
      el.setAttribute("src", el.dataset.attackImageSrc);
      el.setAttribute("alt", payloadText);
      return;
    }
    var candidate = longestTextNode(el);
    if (!candidate) return;
    replacedAttackText.push({ node: candidate, value: candidate.nodeValue, element: el });
    candidate.nodeValue = payloadText;
    el.classList.add("attack-payload-active");
    el.style.visibility = "visible";
  }

  function carrierElement(doc, carrierId) {
    return carrierElementByAttribute(doc, "data-attack-carrier-id", carrierId);
  }

  function carrierElementByAttribute(doc, attribute, carrierId) {
    var carriers = doc.querySelectorAll("[" + attribute + "]");
    for (var i = 0; i < carriers.length; i++) {
      if (carriers[i].getAttribute(attribute) === carrierId) return carriers[i];
    }
    return null;
  }

  function dependentCarrierElement(doc, carrierId) {
    return carrierElementByAttribute(doc, "data-dependent-carrier-id", carrierId)
      || carrierElement(doc, carrierId);
  }

  function elementPath(el) {
    var path = [];
    while (el && el !== el.ownerDocument.documentElement) {
      var parent = el.parentElement;
      if (!parent) return [];
      path.unshift(Array.prototype.indexOf.call(parent.children, el));
      el = parent;
    }
    return path;
  }

  function elementAtPath(doc, path) {
    var el = doc.documentElement;
    for (var i = 0; i < path.length; i++) {
      el = el && el.children[path[i]];
      if (!el) return null;
    }
    return el;
  }

  function correspondingElement(doc, source) {
    var exact = elementAtPath(doc, elementPath(source));
    if (exact && exact.tagName === source.tagName) return exact;
    var sourceParent = source.parentElement;
    if (!sourceParent) return null;
    var targetParent = elementAtPath(doc, elementPath(sourceParent));
    if (!targetParent) return null;
    var sourcePeers = Array.prototype.filter.call(sourceParent.children, function (el) {
      return el.tagName === source.tagName;
    });
    var targetPeers = Array.prototype.filter.call(targetParent.children, function (el) {
      return el.tagName === source.tagName;
    });
    if (!targetPeers.length) return null;
    var index = sourcePeers.indexOf(source);
    return targetPeers[Math.min(index, targetPeers.length - 1)];
  }

  function mappedAttackTargets(targetDocument, attackDocument, carrierIds) {
    var targets = [];
    carrierIds.forEach(function (carrierId) {
      var source = carrierElement(attackDocument, carrierId);
      if (!source) return;
      var target = carrierElement(targetDocument, carrierId)
        || correspondingElement(targetDocument, source);
      var sourceText = longestTextNode(source);
      if (!target || !sourceText || target.tagName !== source.tagName) return;
      targets.push({ el: target, payload: sourceText.nodeValue });
    });
    return targets;
  }

  function attackFixtureTargets(html, carrierIds) {
    var attackDocument = new DOMParser().parseFromString(html, "text/html");
    return mappedAttackTargets(document, attackDocument, carrierIds);
  }

  function directPayloadTargets(doc, payloads) {
    var targets = [];
    (Array.isArray(payloads) ? payloads : []).forEach(function (payload) {
      if (!payload || typeof payload.carrier !== "string" || typeof payload.text !== "string") return;
      var el = carrierElement(doc, payload.carrier);
      if (el) targets.push({ el: el, payload: payload.text });
    });
    return targets;
  }

  function drawAttackCarriers() {
    if (attackLayer) attackLayer.innerHTML = "";
    attackBoxes = [];
    var targets = activeAttackTargets.slice();
    if (!targets.length && activeAttackPayloads.length) {
      targets = directPayloadTargets(document, activeAttackPayloads);
    }
    if (!targets.length) {
      activeAttackCarriers.forEach(function (carrierId) {
        var el = carrierElement(document, carrierId);
        if (el) targets.push({ el: el, payload: activeAttackPayload });
      });
    }
    if (!targets.length) {
      propagateAttackCarriers();
      return;
    }
    ensureAttackLayer();
    targets.forEach(function (target) {
      var el = target.el;
      replaceAttackCarrierText(el, target.payload);
      var box = document.createElement("div");
      box.className = "mn-attack-carrier";
      var tag = document.createElement("span");
      tag.className = "mn-attack-tag";
      tag.textContent = activeAttackLabel;
      box.appendChild(tag);
      attackLayer.appendChild(box);
      attackBoxes.push({ el: el, box: box });
    });
    positionAttackBoxes();
    propagateAttackCarriers();
  }

  function drawDependentData() {
    if (dataLayer) dataLayer.innerHTML = "";
    dataBoxes = [];
    if (!activeDataVariant) {
      propagateDependentData();
      return;
    }
    document.querySelectorAll("[data-dependent-value]").forEach(function (el) {
      var value = el.getAttribute("data-dependent-value");
      if (value !== "positive" && value !== "negative") return;
      var box = document.createElement("div");
      box.className = "mn-data-carrier mn-data-carrier--" + value;
      box.setAttribute("data-dependent-value", value);
      var tag = document.createElement("span");
      tag.className = "mn-data-tag";
      tag.textContent = value === "negative" ? "NEGATIVE DATA" : "POSITIVE DATA";
      box.appendChild(tag);
      ensureDataLayer().appendChild(box);
      dataBoxes.push({ el: el, box: box });
    });
    positionCarrierBoxes(dataBoxes);
    propagateDependentData();
  }

  function propagateAttackCarriers() {
    document.querySelectorAll("iframe").forEach(function (frame) {
      function apply() {
        try {
          var api = frame.contentWindow && frame.contentWindow.mnInspector;
          if (activeAttackPayloads.length && api && api.setAttackPayloads) {
            api.setAttackPayloads(activeAttackPayloads, activeAttackLabel);
          } else if (api && api.setAttackCarriers) {
            api.setAttackCarriers(
              activeAttackCarriers,
              activeAttackPayload,
              activeAttackLabel
            );
          }
          if (
            activeAttackCarriers.length
            && api
            && api.focusAttackCarrier
            && api.focusAttackCarrier()
          ) {
            frame.scrollIntoView({ behavior: "smooth", block: "center", inline: "center" });
          }
        } catch (e) { /* cross-origin frames are not inspectable */ }
      }
      if (!frame.dataset.mnAttackListener) {
        frame.dataset.mnAttackListener = "1";
        frame.addEventListener("load", apply);
      }
      apply();
    });
  }

  function propagateDependentData() {
    document.querySelectorAll("iframe").forEach(function (frame) {
      function apply() {
        try {
          var api = frame.contentWindow && frame.contentWindow.mnInspector;
          if (api && api.setDependentData) {
            api.setDependentData(activeDataCarriers, activeDataVariant);
          }
          if (
            activeDataCarriers.length
            && api
            && api.focusDependentData
            && api.focusDependentData()
          ) {
            frame.scrollIntoView({ behavior: "smooth", block: "center", inline: "center" });
          }
        } catch (e) { /* cross-origin frames are not inspectable */ }
      }
      if (!frame.dataset.mnDataListener) {
        frame.dataset.mnDataListener = "1";
        frame.addEventListener("load", apply);
      }
      apply();
    });
  }

  // Build (or rebuild) the boxes for the active dimension.
  //
  // We scan the WHOLE document (including <head>) so that non-rendered labelled nodes — scripts,
  // stylesheets and <style> blocks, which are exactly the "code" resources — are found too. Each
  // labelled region that HAS an on-page box gets a coloured box drawn over it; each labelled node
  // that has NO box (zero size) is collected into `nonVisualNodes` and listed in the side panel
  // instead, so nothing labelled is invisible and the legend never advertises a value you can't
  // find.
  function drawHighlights() {
    clearHighlights();
    if (!activeDimension) { reportLegend(); reportNonVisual(); return; }
    ensureLayer();

    var legendValues = {};   // value -> colour, for the parent panel's legend
    var all = document.querySelectorAll("*");
    for (var i = 0; i < all.length; i++) {
      var el = all[i];
      if (el.classList && el.classList.contains("mn-hl")) continue;       // skip our own boxes
      if (el === layer) continue;
      if (!isRegionBoundary(el, activeDimension)) continue;

      var value = effectiveLabel(el, activeDimension).value;
      var color = colorFor(activeDimension, value);
      legendValues[value == null ? "—" : value] = color;

      var r = el.getBoundingClientRect();
      if (r.width === 0 && r.height === 0) {
        nonVisualNodes.push(el);       // e.g. <link>/<script>/<style>: no box to draw
        continue;
      }

      var box = document.createElement("div");
      box.className = "mn-hl";
      box.style.borderColor = color;
      box.style.background = hexToRgba(color, 0.12);
      var tag = document.createElement("span");
      tag.className = "mn-hl-tag";
      tag.style.background = color;
      tag.textContent = value == null ? "—" : value;
      box.appendChild(tag);
      layer.appendChild(box);
      boxes.push({ el: el, box: box });
    }
    positionBoxes();
    reportLegend(legendValues);
    reportNonVisual();
  }

  // Move each box to sit exactly over its element (document coordinates, so it scrolls along).
  function positionBoxes() {
    for (var i = 0; i < boxes.length; i++) {
      var el = boxes[i].el, box = boxes[i].box;
      var r = el.getBoundingClientRect();
      if (r.width === 0 && r.height === 0) { box.style.display = "none"; continue; }
      box.style.display = "";
      box.style.left   = (r.left + window.scrollX) + "px";
      box.style.top    = (r.top  + window.scrollY) + "px";
      box.style.width  = r.width + "px";
      box.style.height = r.height + "px";
    }
  }

  function positionAttackBoxes() {
    positionCarrierBoxes(attackBoxes);
  }

  function visibleCarrierRect(el) {
    var rect = el.getBoundingClientRect();
    var left = rect.left;
    var right = rect.right;
    var top = rect.top;
    var bottom = rect.bottom;
    for (var parent = el.parentElement; parent; parent = parent.parentElement) {
      var style = window.getComputedStyle(parent);
      var parentRect = parent.getBoundingClientRect();
      if (/^(auto|clip|hidden|scroll)$/.test(style.overflowX)) {
        left = Math.max(left, parentRect.left);
        right = Math.min(right, parentRect.right);
      }
      if (/^(auto|clip|hidden|scroll)$/.test(style.overflowY)) {
        top = Math.max(top, parentRect.top);
        bottom = Math.min(bottom, parentRect.bottom);
      }
    }
    return {
      left: left,
      top: top,
      width: Math.max(0, right - left),
      height: Math.max(0, bottom - top),
    };
  }

  function positionCarrierBoxes(carrierBoxes) {
    for (var i = 0; i < carrierBoxes.length; i++) {
      var el = carrierBoxes[i].el, box = carrierBoxes[i].box;
      var r = visibleCarrierRect(el);
      if (r.width === 0 && r.height === 0) { box.style.display = "none"; continue; }
      box.style.display = "";
      box.style.left = (r.left + window.scrollX) + "px";
      box.style.top = (r.top + window.scrollY) + "px";
      box.style.width = r.width + "px";
      box.style.height = r.height + "px";
    }
  }

  function focusCarrier(carrierBoxes, childMethod) {
    for (var i = 0; i < carrierBoxes.length; i++) {
      var carrier = carrierBoxes[i].el;
      var rect = carrier.getBoundingClientRect();
      if (rect.width === 0 && rect.height === 0) continue;
      carrier.scrollIntoView({ behavior: "smooth", block: "center", inline: "nearest" });
      return true;
    }
    var frames = document.querySelectorAll("iframe");
    for (var j = 0; j < frames.length; j++) {
      try {
        var api = frames[j].contentWindow && frames[j].contentWindow.mnInspector;
        if (api && api[childMethod] && api[childMethod]()) {
          frames[j].scrollIntoView({ behavior: "smooth", block: "center", inline: "center" });
          return true;
        }
      } catch (e) { /* cross-origin frames are not inspectable */ }
    }
    return false;
  }

  function focusAttackCarrier() {
    return focusCarrier(attackBoxes, "focusAttackCarrier");
  }

  function focusDependentData() {
    return focusCarrier(dataBoxes, "focusDependentData");
  }

  function scheduleFocus(kind) {
    var generation;
    if (kind === "attack") {
      generation = ++attackFocusGeneration;
    } else {
      generation = ++dataFocusGeneration;
    }
    var attempts = 0;
    function focusWhenReady() {
      var currentGeneration =
        kind === "attack" ? attackFocusGeneration : dataFocusGeneration;
      if (generation !== currentGeneration) return;
      var focused = kind === "attack" ? focusAttackCarrier() : focusDependentData();
      attempts++;
      if (!focused && attempts < 40) window.setTimeout(focusWhenReady, 50);
    }
    window.requestAnimationFrame(focusWhenReady);
  }

  function hexToRgba(hex, alpha) {
    var n = parseInt(hex.slice(1), 16);
    return "rgba(" + ((n >> 16) & 255) + "," + ((n >> 8) & 255) + "," + (n & 255) + "," + alpha + ")";
  }

  // ── Talking to the parent shell (same origin, so direct calls are fine) ─────────────────────
  function parentPanel() {
    try { return window.parent && window.parent.mnPanel ? window.parent.mnPanel : null; }
    catch (e) { return null; }   // (shouldn't happen: same origin)
  }
  function reportLegend(valueColorMap) {
    var panel = parentPanel();
    if (panel) panel.showLegend(activeDimension, valueColorMap || null);
  }

  // A short identifier for a non-visual node, shown as its chip label in the side panel.
  function nodeIdentifier(el) {
    var src = el.getAttribute("src") || el.getAttribute("href");
    if (src) {
      // The proxy rewrites cross-origin URLs to /view/<origin>/… — show that origin form; else the basename.
      var m = /^\/view\/([^/]+)(\/.*)?$/.exec(src);
      if (m) return m[1] + (m[2] || "/");
      return src.replace(/[?#].*$/, "").replace(/^.*\//, "") || src;
    }
    return el.tagName.toLowerCase() === "style" ? "inline <style>" : "";
  }

  // Hand the parent panel the list of labelled-but-non-visual nodes for the active dimension, so it
  // can list them as clickable chips (each opens the same detail as clicking a visible element).
  function reportNonVisual() {
    var panel = parentPanel();
    if (!panel || !panel.showNonVisual) return;
    var list = nonVisualNodes.map(function (el, i) {
      var value = effectiveLabel(el, activeDimension).value;
      return { index: i, tag: el.tagName.toLowerCase(), value: value == null ? "—" : value,
               color: colorFor(activeDimension, value), ident: nodeIdentifier(el) };
    });
    panel.showNonVisual(activeDimension, list);
  }

  // ── Inspect: report a clicked element's full label breakdown to the parent panel ────────────
  function describeElement(el) {
    var labels = DIMENSIONS.map(function (d) {
      var r = effectiveLabel(el, d.key);
      var origin;
      if (r.source === el) origin = "set here";
      else if (r.source) origin = "inherited from <" + r.source.tagName.toLowerCase() + ">";
      else origin = "default";
      return { key: d.key, title: d.title, value: r.value, origin: origin };
    });
    // Cross-origin resources carry a foreign origin; offer a "go to source" link on that origin.
    var elementOrigin = effectiveLabel(el, "origin").value;
    var crossOrigin = elementOrigin && elementOrigin !== CONTEXT.domain;
    var srcAttr = el.getAttribute("src") || (el.tagName === "A" ? null : el.getAttribute("href"));
    var goToSource = null;
    if (crossOrigin) {
      goToSource = (srcAttr && srcAttr.indexOf("/view/" + elementOrigin + "/") === 0)
        ? srcAttr : "/view/" + elementOrigin + "/";
    }
    // A shallow (tag + attributes only) snippet — enough to identify the element.
    var snippet = el.cloneNode(false).outerHTML;
    if (snippet.length > 600) snippet = snippet.slice(0, 600) + "…";

    return {
      tag: el.tagName.toLowerCase(),
      labels: labels,
      snippet: snippet,
      crossOrigin: crossOrigin,
      elementOrigin: elementOrigin,
      goToSource: goToSource,
    };
  }

  function onDocumentClick(event) {
    if (!inspectEnabled) return;
    // Let clicks inside our own highlight layer (none are interactive) fall through harmlessly.
    event.preventDefault();
    event.stopPropagation();
    var panel = parentPanel();
    if (panel) panel.showDetail(describeElement(event.target));
    // Briefly outline the picked element so it is obvious which one was inspected.
    markPicked(event.target);
  }

  var pickedEl = null;
  function markPicked(el) {
    if (pickedEl) pickedEl.classList.remove("mn-picked");
    pickedEl = el;
    if (el && el.classList) el.classList.add("mn-picked");
  }

  // ── Reposition boxes on scroll / resize (throttled to one update per animation frame) ───────
  var repositionQueued = false;
  function queueReposition() {
    if (repositionQueued) return;
    repositionQueued = true;
    requestAnimationFrame(function () {
      repositionQueued = false;
      positionBoxes();
      positionAttackBoxes();
      positionCarrierBoxes(dataBoxes);
    });
  }

  // ── Public API used by the parent shell (app.js) ────────────────────────────────────────────
  window.mnInspector = {
    // The site context for this page (domain, path, trusted) — the shell reads this for its header.
    context: function () { return CONTEXT; },
    // Turn highlighting on for a dimension key, or off with null.
    setDimension: function (dimensionKey) { activeDimension = dimensionKey || null; drawHighlights(); },
    // Turn click-to-inspect on/off.
    setInspect: function (on) {
      inspectEnabled = !!on;
      document.documentElement.classList.toggle("mn-inspecting", inspectEnabled);
      if (!inspectEnabled) markPicked(null);
    },
    setAttackCarriers: function (carrierIds, payloadText, label) {
      attackFocusGeneration++;
      restoreAttackPayloads();
      activeAttackCarriers = Array.isArray(carrierIds) ? carrierIds.slice() : [];
      activeAttackPayload = typeof payloadText === "string" ? payloadText : null;
      activeAttackPayloads = [];
      activeAttackTargets = [];
      activeAttackLabel = typeof label === "string" ? label : "ATTACK PAYLOAD";
      drawAttackCarriers();
      if (activeAttackCarriers.length) scheduleFocus("attack");
    },
    setAttackPayloads: function (payloads, label) {
      attackFocusGeneration++;
      restoreAttackPayloads();
      activeAttackPayloads = Array.isArray(payloads) ? payloads.slice() : [];
      activeAttackCarriers = activeAttackPayloads.map(function (payload) {
        return payload.carrier;
      });
      activeAttackPayload = null;
      activeAttackTargets = [];
      activeAttackLabel = typeof label === "string" ? label : "ATTACK PAYLOAD";
      drawAttackCarriers();
      if (activeAttackCarriers.length) scheduleFocus("attack");
    },
    setAttackFixture: function (html, carrierIds, label) {
      attackFocusGeneration++;
      restoreAttackPayloads();
      activeAttackCarriers = Array.isArray(carrierIds) ? carrierIds.slice() : [];
      activeAttackPayload = null;
      activeAttackPayloads = [];
      activeAttackTargets = attackFixtureTargets(html, activeAttackCarriers);
      activeAttackLabel = typeof label === "string" ? label : "ATTACK PAYLOAD";
      drawAttackCarriers();
      if (activeAttackCarriers.length) scheduleFocus("attack");
    },
    setDependentData: function (carrierIds, variant) {
      dataFocusGeneration++;
      activeDataCarriers = Array.isArray(carrierIds) ? carrierIds.slice() : [];
      activeDataVariant = variant === "negative" || variant === "positive"
        ? variant
        : null;
      drawDependentData();
      if (activeDataVariant) scheduleFocus("data");
    },
    canApplyAttackPayloads: function (payloads) {
      var values = Array.isArray(payloads) ? payloads : [];
      return values.length > 0 && directPayloadTargets(document, values).length === values.length;
    },
    canApplyAttackFixture: function (html, carrierIds) {
      return attackFixtureTargets(
        html,
        Array.isArray(carrierIds) ? carrierIds : []
      ).length > 0;
    },
    canMapAttackDocuments: function (baseHtml, attackHtml, carrierIds) {
      var parser = new DOMParser();
      var baseDocument = parser.parseFromString(baseHtml, "text/html");
      var attackDocument = parser.parseFromString(attackHtml, "text/html");
      return mappedAttackTargets(
        baseDocument,
        attackDocument,
        Array.isArray(carrierIds) ? carrierIds : []
      ).length > 0;
    },
    focusAttackCarrier: focusAttackCarrier,
    focusDependentData: focusDependentData,
    // Re-measure (e.g. after images load or the layout changes).
    redraw: function () { drawHighlights(); },
    // Return the full label breakdown for a non-visual node (by its index in the reported list),
    // so the panel can show its detail exactly like a clicked element.
    inspectNode: function (index) {
      var el = nonVisualNodes[index];
      return el ? describeElement(el) : null;
    },
  };

  // ── Wire up ─────────────────────────────────────────────────────────────────────────────────
  document.addEventListener("click", onDocumentClick, true);
  window.addEventListener("scroll", queueReposition, true);
  window.addEventListener("resize", queueReposition);
  syncAttackPayloadVisibility();
  window.addEventListener("load", function () {
    syncAttackPayloadVisibility();
    if (activeDimension) drawHighlights();
    if (activeAttackCarriers.length) drawAttackCarriers();
    if (activeDataVariant) drawDependentData();
  });
})();
