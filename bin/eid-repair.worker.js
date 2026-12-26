// @gerege-systems/eid-mongolia-sdk/repair — засварын worker: нэг файл, нэг worker (SDK дараа нь terminate хийнэ).
// wasm-ийг SDK татаж шалгаад байтаар нь өгдөг тул worker зөвхөн scan.js, qpdf.js-ийг ачаална, өөр сүлжээний хүсэлт үгүй.
// CSP (worker-ийн хариу): default-src 'none'; script-src 'self' 'wasm-unsafe-eval'.
(function () {
  // scripts/qpdf-wasm/repair.cc-ийн Status.
  var STATUS = ["OK", "REPAIR_FAILED", "ENCRYPTED", "SIGNED", "SIGNATURE_UNDECIDED", "OUTPUT_TOO_LARGE", "CONTENT_LOST", "REVISION_UNDECIDED"];
  var off = function () {};
  var text = function (e) { return String((e && e.message) || e); };

  self.onmessage = function (ev) {
    self.onmessage = null;
    var job = ev.data;
    var refuse = function (code, message) { self.postMessage({ type: "refused", code: code, message: message }); };
    try {
      importScripts("scan.js", "qpdf.js");
    } catch (e) {
      self.postMessage({ type: "load-error", message: text(e) });
      return;
    }
    // Түүхий шалгалт дуусаж, цэвэр гарсны дараа л qpdf ажиллана; гаралтыг мөн шалгаж байж буцаана.
    var scan = self.eidRepairScan.findSignature;
    var pdf = new Uint8Array(job.pdf);
    var started;
    try {
      var found = scan(pdf);
      if (found !== null) return refuse(found, "scan: input");
    } catch (e) {
      return refuse("SIGNATURE_UNDECIDED", "scan: " + text(e));
    }
    try {
      started = self.createEidRepair({ wasmBinary: job.wasm, print: off, printErr: off });
    } catch (e) {
      self.postMessage({ type: "load-error", message: text(e) });
      return;
    }
    started.then(function (m) {
      try {
        var p = m._malloc(pdf.length);
        if (!p) throw new Error("malloc");
        m.HEAPU8.set(pdf, p);
        var status = STATUS[m._eid_repair(p, pdf.length, job.maxOutput)] || "REPAIR_FAILED";
        var message = m.UTF8ToString(m._eid_repair_message());
        if (status !== "OK") return refuse(status, message);
        var at = m._eid_repair_output();
        var out = m.HEAPU8.slice(at, at + m._eid_repair_output_size());
        var left = scan(out);
        if (left !== null) return refuse(left, "scan: output");
        self.postMessage({ type: "done", scanned: true, pdf: out.buffer, pages: m._eid_repair_pages(), warnings: m._eid_repair_warnings(), message: message }, [out.buffer]);
      } catch (e) {
        // wasm trap, санах ойн хязгаар.
        refuse("REPAIR_FAILED", text(e));
      }
    }, function (e) {
      self.postMessage({ type: "load-error", message: text(e) });
    });
  };
})();
