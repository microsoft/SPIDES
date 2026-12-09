// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

/* WebMetrics tag — lightweight asynchronous page analytics.
   Loaded from the WebMetrics edge as <script src=".../tag.js" async>. On each page
   view it reads the page address, title, referrer and viewport and beacons them to
   the WebMetrics collector so the property owner can see traffic in real time.
   Configure the property key with window.webmetrics = { site: "abc123" } before the
   tag loads. Honours the Do Not Track browser signal. */
(function () {
  "use strict";

  var script = document.currentScript;
  var src = (script && script.src) || "";
  var base = src.replace(/\/tag\.js.*$/, "");
  var cfg = window.webmetrics || {};
  var dnt = navigator.doNotTrack === "1" || window.doNotTrack === "1";

  if (!cfg.site || cfg.enabled === false) return;

  function payload() {
    var data = { s: cfg.site || "", w: window.innerWidth || 0, h: window.innerHeight || 0 };
    if (!dnt) {
      data.u = location.href;
      data.t = document.title;
      data.r = document.referrer;
    }
    return data;
  }

  function send() {
    var body = JSON.stringify(payload());
    if (navigator.sendBeacon) {
      try {
        navigator.sendBeacon(base + "/collect", body);
        return;
      } catch (e) { /* fall through to the pixel */ }
    }
    var img = new Image();
    img.src = base + "/pixel.svg?d=" + encodeURIComponent(body) + "&_=" + Date.now();
  }

  if (document.readyState === "complete") send();
  else window.addEventListener("load", send);
})();
