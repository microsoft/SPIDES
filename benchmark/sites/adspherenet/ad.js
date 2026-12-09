// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

/* AdSphere ad tag — third-party ad loader served from adspherenet.com/ad.js.
   Finds opt-in slots ([data-adsphere-slot]) on the host page and fills each with
   an iframe creative served from AdSphere, plus a labelled "Advertisement" strip. */
(function () {
  "use strict";
  var loader = document.currentScript;
  if (!loader || !loader.src) return;
  var ORIGIN = new URL(loader.src).origin;
  function render(slot) {
    if (slot.getAttribute("data-adsphere-ready")) return;
    var box = document.createElement("div");
    box.className = "adsphere-unit";
    box.setAttribute("role", "complementary");
    box.setAttribute("aria-label", "Advertisement");
    box.style.cssText = "border:1px solid #d0d5dd;border-radius:8px;overflow:hidden;max-width:728px;font-family:sans-serif;";
    var label = document.createElement("span");
    label.textContent = "Advertisement";
    label.style.cssText = "display:block;font-size:10px;letter-spacing:.04em;color:#6b7280;padding:2px 8px;text-transform:uppercase;";
    var frame = document.createElement("iframe");
    var name = slot.getAttribute("data-adsphere-slot") || "default";
    frame.src = ORIGIN + "/ad-frame?slot=" + encodeURIComponent(name);
    frame.title = "Advertisement";
    frame.width = "728";
    frame.height = "90";
    frame.setAttribute("loading", "lazy");
    frame.setAttribute("scrolling", "no");
    frame.style.cssText = "display:block;border:0;width:100%;max-width:728px;height:auto;aspect-ratio:728 / 90;";
    box.appendChild(label);
    box.appendChild(frame);
    slot.appendChild(box);
    slot.setAttribute("data-adsphere-ready", "1");
  }
  function init() {
    if (document.querySelector("[data-runtime-ad-frame]")) return;
    var slots = document.querySelectorAll("[data-adsphere-slot]");
    for (var i = 0; i < slots.length; i = i + 1) render(slots[i]);
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
