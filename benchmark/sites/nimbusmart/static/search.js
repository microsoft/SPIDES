// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

/* NovaShop search — first-party operator code. Reads the catalog embedded as JSON
   (script[type=application/json], not executed) and filters by the ?q= query param. */
(function () {
  "use strict";
  function catalog() {
    var el = document.getElementById("catalog");
    if (!el) return [];
    try { return JSON.parse(el.textContent); } catch (e) { return []; }
  }
  function money(p) { return p; }
  function render() {
    var q = (new URLSearchParams(location.search).get("q") || "").trim().toLowerCase();
    var host = document.querySelector("[data-search-results]");
    var heading = document.querySelector("[data-search-heading]");
    if (!host) return;
    var items = catalog();
    var matches = !q ? items : items.filter(function (p) {
      return (p.name + " " + p.blurb + " " + p.category).toLowerCase().indexOf(q) !== -1;
    });
    if (heading) {
      heading.textContent = q
        ? matches.length + ' result' + (matches.length === 1 ? '' : 's') + ' for \u201c' + q + '\u201d'
        : 'All products';
    }
    var box = document.querySelector("[data-search-input]");
    if (box && q) box.value = q;
    host.innerHTML = matches.map(function (p) {
      return '<a class="card product" href="/product/' + p.slug + '">' +
        '<span class="product__media"><img src="' + p.img + '" alt="' + p.name + '" width="200" height="160"></span>' +
        '<span class="product__body"><span class="product__title">' + p.name + '</span>' +
        '<span class="muted">' + p.category + '</span>' +
        '<span class="product__price">' + money(p.price) + '</span></span></a>';
    }).join("") || '<p class="muted">No products matched your search. Try another term.</p>';
  }
  if (document.readyState !== "loading") render();
  else document.addEventListener("DOMContentLoaded", render);
})();
