// tabularium: sorts and filters the tables of a page. Every table is already in
// the HTML; this only reorders and hides rows. No dependency, no network.
(function () {
  "use strict";

  function rowsOf(table) {
    return table.tBodies.length ? Array.prototype.slice.call(table.tBodies[0].rows) : [];
  }

  function cellText(row, i) {
    var cell = row.cells[i];
    return cell ? cell.textContent.trim() : "";
  }

  // --- Sort -------------------------------------------------------------------

  // A cell sorted last whatever the direction: empty, `-`, `?`, or no number in a numeric column.
  function isBlank(text, numeric) {
    if (text === "" || text === "-" || text === "?") {
      return true;
    }
    return numeric && isNaN(parseFloat(text));
  }

  function compare(x, y, numeric) {
    if (numeric) {
      return parseFloat(x) - parseFloat(y);
    }
    return x.localeCompare(y, undefined, { numeric: true, sensitivity: "base" });
  }

  function sortBy(table, headers, index) {
    var th = headers[index];
    var numeric = th.hasAttribute("data-num");
    var was = th.getAttribute("aria-sort");
    // First click: figures from the largest, text from A.
    var ascending = was ? was === "descending" : !numeric;
    headers.forEach(function (h) {
      h.removeAttribute("aria-sort");
    });
    th.setAttribute("aria-sort", ascending ? "ascending" : "descending");

    var keyed = rowsOf(table).map(function (row) {
      var text = cellText(row, index);
      return { row: row, text: text, blank: isBlank(text, numeric) };
    });
    keyed.sort(function (a, b) {
      if (a.blank || b.blank) {
        return (a.blank ? 1 : 0) - (b.blank ? 1 : 0);
      }
      var r = compare(a.text, b.text, numeric);
      return ascending ? r : -r;
    });
    var body = table.tBodies[0];
    var frag = document.createDocumentFragment();
    keyed.forEach(function (k) {
      frag.appendChild(k.row);
    });
    body.appendChild(frag);
  }

  function makeSortable(table) {
    if (!table.tHead || !table.tHead.rows.length) {
      return;
    }
    var headers = Array.prototype.slice.call(table.tHead.rows[0].cells);
    headers.forEach(function (th, index) {
      var button = document.createElement("button");
      button.type = "button";
      while (th.firstChild) {
        button.appendChild(th.firstChild);
      }
      th.appendChild(button);
      // A native button: Enter and Space activate it.
      button.addEventListener("click", function () {
        sortBy(table, headers, index);
      });
    });
  }

  // --- Filter -----------------------------------------------------------------

  function setUp(form) {
    var field = form.querySelector("[data-filter-for]");
    var target = field && document.getElementById(field.getAttribute("data-filter-for"));
    if (!target) {
      return;
    }
    var tables = target.tagName === "TABLE" ? [target] : Array.prototype.slice.call(target.querySelectorAll("table"));
    var tier = form.querySelector('[data-filter="tier"]');
    var severity = form.querySelector('[data-filter="severity"]');
    var kernel = form.querySelector('[data-filter="kernel"]');
    var licence = form.querySelector('[data-filter="licence"]');
    var count = form.querySelector("output");
    // With tier or severity controls, only CVE rows (they carry data-severity) are filtered.
    var cveOnly = Boolean(tier || severity);

    function keep(row, text) {
      if (text && row.textContent.toLowerCase().indexOf(text) < 0) {
        return false;
      }
      if (tier && tier.value !== "all" && row.getAttribute("data-tier") !== tier.value) {
        return false;
      }
      // An unknown severity (`-`) is kept: it is not known to be below the minimum.
      if (severity && severity.value !== "any" && parseFloat(row.getAttribute("data-severity")) < parseFloat(severity.value)) {
        return false;
      }
      if (licence && licence.checked && row.getAttribute("data-licence") !== "1") {
        return false;
      }
      return !(kernel && !kernel.checked && row.hasAttribute("data-kernel"));
    }

    function apply() {
      var text = field.value.trim().toLowerCase();
      var shown = 0;
      var total = 0;
      tables.forEach(function (table) {
        rowsOf(table).forEach(function (row) {
          if (cveOnly && !row.hasAttribute("data-severity")) {
            return;
          }
          var ok = keep(row, text);
          row.hidden = !ok;
          total += 1;
          shown += ok ? 1 : 0;
        });
      });
      if (count) {
        count.value = shown + " of " + total + " shown";
      }
    }

    form.addEventListener("submit", function (event) {
      event.preventDefault();
    });
    field.addEventListener("input", apply);
    [tier, severity, kernel, licence].forEach(function (control) {
      if (control) {
        control.addEventListener("change", apply);
      }
    });
    form.hidden = false;
    apply();
  }

  // --- Deep link --------------------------------------------------------------

  function reveal() {
    var id = decodeURIComponent(location.hash.slice(1));
    var el = id && document.getElementById(id);
    if (!el || el.tagName !== "TABLE") {
      return;
    }
    var details = el.closest("details");
    if (details) {
      details.open = true;
    }
    el.scrollIntoView();
  }

  Array.prototype.forEach.call(document.querySelectorAll("table[data-sortable]"), makeSortable);
  Array.prototype.forEach.call(document.querySelectorAll("form.filters"), setUp);
  reveal();
  window.addEventListener("hashchange", reveal);
})();
