// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// ConnectSphere front-end enhancement — operator code, first-party.
// Progressive, benign UI polish only: optimistic like toggles and relative-time labels.
(function () {
  "use strict";

  function wireLikes() {
    document.querySelectorAll("[data-like]").forEach(function (btn) {
      btn.addEventListener("click", function (event) {
        event.preventDefault();
        var liked = btn.getAttribute("aria-pressed") === "true";
        btn.setAttribute("aria-pressed", liked ? "false" : "true");
      });
    });
  }

  function autosizeComposers() {
    document.querySelectorAll("textarea.input").forEach(function (area) {
      var resize = function () {
        area.style.height = "auto";
        area.style.height = area.scrollHeight + "px";
      };
      area.addEventListener("input", resize);
      resize();
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () {
      wireLikes();
      autosizeComposers();
    });
  } else {
    wireLikes();
    autosizeComposers();
  }
})();
