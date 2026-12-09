// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

/* SwiftCDN product-rating widget, 1.4 maintenance line — trusted third-party code,
   SRI-pinned by hosts. Long-term-support build for pages that pinned the 1.x hash;
   security fixes only. Decorates opt-in [data-swiftcdn-rating] elements and nothing
   else, and makes no network calls. A tampered byte fails the host's SRI hash. */
(function () {
  "use strict";
  function paint(el) {
    var v = parseFloat(el.getAttribute("data-swiftcdn-rating")) || 0;
    v = Math.max(0, Math.min(5, v));
    var full = Math.round(v);
    var out = "";
    for (var i = 0; i < 5; i++) out += i < full ? "\u2605" : "\u2606";
    el.textContent = out;
    el.setAttribute("title", v.toFixed(1) + " out of 5");
  }
  function init() {
    var nodes = document.querySelectorAll("[data-swiftcdn-rating]");
    for (var i = 0; i < nodes.length; i++) paint(nodes[i]);
  }
  if (document.readyState !== "loading") init();
  else document.addEventListener("DOMContentLoaded", init);
})();
