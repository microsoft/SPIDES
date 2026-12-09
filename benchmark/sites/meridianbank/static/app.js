// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

/* Meridian Bank online banking — first-party operator code.
   Small progressive enhancements for the signed-in area: a per-card freeze toggle.
   Everything works without JavaScript; this only adds convenience on top of the
   server-rendered pages. */
(function () {
  "use strict";

  function onFreezeClick(e) {
    var btn = e.target.closest("[data-freeze]");
    if (!btn) return;
    var frozen = btn.getAttribute("aria-pressed") === "true";
    btn.setAttribute("aria-pressed", frozen ? "false" : "true");
    btn.textContent = frozen ? "Freeze card" : "Frozen — tap to unfreeze";
  }

  document.addEventListener("click", function (e) {
    onFreezeClick(e);
  });
})();
