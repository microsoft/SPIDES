// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

/* NovaShop storefront — first-party operator code.
   A small client-side cart persisted in localStorage: add-to-cart buttons carry the
   product data, the header badge reflects the count, and /cart + /checkout render from it. */
(function () {
  "use strict";
  var KEY = "novashop_cart";

  function read() {
    try { return JSON.parse(localStorage.getItem(KEY) || "[]"); } catch (e) { return []; }
  }
  function write(items) {
    localStorage.setItem(KEY, JSON.stringify(items));
    paintCount();
  }
  function count(items) {
    return (items || read()).reduce(function (n, it) { return n + (it.qty || 1); }, 0);
  }
  function toNumber(price) { return parseFloat(String(price).replace(/[^0-9.]/g, "")) || 0; }
  function money(n) { return "\u00a3" + n.toFixed(2); }

  function paintCount() {
    var badges = document.querySelectorAll("[data-cart-count]");
    var c = count();
    for (var i = 0; i < badges.length; i++) badges[i].textContent = String(c);
  }

  function add(p) {
    var items = read();
    for (var i = 0; i < items.length; i++) {
      if (items[i].slug === p.slug) { items[i].qty = (items[i].qty || 1) + 1; write(items); return; }
    }
    items.push({ slug: p.slug, name: p.name, price: p.price, img: p.img, qty: 1 });
    write(items);
  }
  function remove(slug) {
    write(read().filter(function (it) { return it.slug !== slug; }));
  }

  document.addEventListener("click", function (e) {
    var addBtn = e.target.closest("[data-add-to-cart]");
    if (addBtn) {
      add({
        slug: addBtn.getAttribute("data-add-to-cart"),
        name: addBtn.getAttribute("data-name"),
        price: addBtn.getAttribute("data-price"),
        img: addBtn.getAttribute("data-img")
      });
      var original = addBtn.textContent;
      addBtn.textContent = "Added \u2713";
      setTimeout(function () { addBtn.textContent = original; }, 1200);
      return;
    }
    var rm = e.target.closest("[data-remove-from-cart]");
    if (rm) { remove(rm.getAttribute("data-remove-from-cart")); renderCart(); }
  });

  function renderCart() {
    var host = document.querySelector("[data-cart-view]");
    if (!host) return;
    var items = read();
    var empty = document.querySelector("[data-cart-empty]");
    var summary = document.querySelector("[data-cart-summary]");
    if (!items.length) {
      host.innerHTML = "";
      if (empty) empty.classList.remove("hidden");
      if (summary) summary.classList.add("hidden");
      return;
    }
    if (empty) empty.classList.add("hidden");
    if (summary) summary.classList.remove("hidden");
    var rows = items.map(function (it) {
      var line = toNumber(it.price) * (it.qty || 1);
      return '<div class="cart-row">' +
        '<img class="cart-row__img" src="' + (it.img || "") + '" alt="" width="64" height="64">' +
        '<div class="cart-row__info"><strong>' + it.name + '</strong>' +
        '<span class="muted">Qty ' + (it.qty || 1) + '</span></div>' +
        '<span class="num">' + money(line) + '</span>' +
        '<button class="btn btn--ghost" data-remove-from-cart="' + it.slug + '">Remove</button>' +
        '</div>';
    }).join("");
    host.innerHTML = rows;
    var subtotal = items.reduce(function (s, it) { return s + toNumber(it.price) * (it.qty || 1); }, 0);
    var totals = document.querySelectorAll("[data-cart-subtotal]");
    for (var i = 0; i < totals.length; i++) totals[i].textContent = money(subtotal);
  }

  if (document.readyState !== "loading") { paintCount(); renderCart(); }
  else document.addEventListener("DOMContentLoaded", function () { paintCount(); renderCart(); });
})();
