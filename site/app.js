const $ = (id) => document.getElementById(id);
const MAX_FILE = 50e6;
const SKIP = /(^|\/)(\.git|node_modules|\.venv|venv|__pycache__)\//;

// A worker started from a blob inherits this page's Content-Security-Policy; one started from a URL would not.
// That policy is what stops the engine from contacting any other website.
let nextId = 0;
const waiting = new Map();
const boot = `
  const queue = []; let handle;
  onmessage = (e) => handle ? run(e.data) : queue.push(e.data);
  const run = (m) => { try { postMessage(handle(m)) } catch (err) { postMessage({ id: m.id, error: String(err.message || err) }) } };
  try {
    const mod = await import(${JSON.stringify(new URL("worker.js", location.href).href)});
    await mod.start(${JSON.stringify(new URL("./", location.href).href)});
    handle = mod.handle; postMessage({ ready: true }); queue.forEach(run);
  } catch (err) { postMessage({ fatal: String(err.message || err) }) }`;
let ready;

function engine() {
  ready ??= new Promise((resolve, reject) => {
    const worker = new Worker(URL.createObjectURL(new Blob([boot], { type: "text/javascript" })), { type: "module" });
    worker.onmessage = ({ data }) => {
      if (data.ready) return resolve(worker);
      if (data.fatal) return reject(new Error(data.fatal));
      const job = waiting.get(data.id);
      waiting.delete(data.id);
      data.error ? job.reject(new Error(data.error)) : job.resolve(data);
    };
    worker.onerror = (e) => reject(new Error(e.message || "The engine could not start"));
  });
  return ready;
}

async function ask(action, name, bytes) {
  const worker = await engine();
  return new Promise((resolve, reject) => {
    const id = ++nextId;
    waiting.set(id, { resolve, reject });
    worker.postMessage({ id, action, name, bytes });
  });
}

const make = (tag, className, text) => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text) node.textContent = text;
  return node;
};

function row(finding, file) {
  const li = make("li", finding.severity);
  li.append(make("span", "tag", finding.severity === "error" ? "Fix" : "Check"));
  const body = make("div");
  body.append(make("div", "", finding.message));
  body.append(make("div", "where", finding.line > 1 ? `${file.path}, line ${finding.line}` : file.path));
  if (finding.cleanable) {
    const button = make("button", "", "Download a clean copy");
    button.onclick = async () => {
      button.disabled = true;
      try {
        const { bytes } = await ask("clean", file.path, await file.blob.arrayBuffer());
        const link = make("a");
        link.href = URL.createObjectURL(new Blob([bytes]));
        link.download = "clean-" + file.path.split("/").pop();
        link.click();
        button.textContent = "Saved";
      } catch (err) {
        button.textContent = "This one needs exiftool";
      }
    };
    body.append(button);
  } else if (finding.hint) {
    body.append(make("div", "fix", finding.hint));
  }
  li.append(body);
  return li;
}

let busy = false;
async function check(files) {
  if (busy) return;
  const wanted = files.filter((f) => !SKIP.test("/" + f.path));
  if (!wanted.length) return void ($("status").textContent = "There are no files to check in there.");
  busy = true;
  document.querySelectorAll("#drop button").forEach((b) => (b.disabled = true));
  $("results").hidden = true;
  $("list").replaceChildren();
  $("status").textContent = "Getting the checker ready. The first time takes a few seconds.";
  const rows = [], problems = [];
  let checked = 0;
  $("linked").hidden = true;
  $("dossier").hidden = true;
  try {
    await engine();
    await ask("reset");
    for (const file of wanted) {
      $("status").textContent = `Checking ${++checked} of ${wanted.length}`;
      if (file.blob.size > MAX_FILE) { problems.push(`${file.path} is too large for this page`); continue; }
      try {
        const { report } = await ask("scan", file.path, await file.blob.arrayBuffer());
        for (const finding of report) rows.push({ finding, file });
      } catch { problems.push(`${file.path} could not be read`); }
    }
    const { links } = await ask("links");
    $("links").replaceChildren(...links.map((x) => {
      const li = make("li");
      li.append(make("span", "", x.kind + ": "), make("b", "", x.value), make("span", "where", "  in " + x.folders.join(", ")));
      return li;
    }));
    $("linked").hidden = !links.length;
    const { lines } = await ask("dossier");
    let last = "";
    $("dossier-lines").replaceChildren(...lines.flatMap((x) => {
      const dt = make("dt", "", x.section === last ? "" : x.section);
      last = x.section;
      const dd = make("dd");
      x.text.replaceAll("⟧", "⟦").split("⟦").forEach((part, i) => dd.append(i % 2 ? make("b", "", part) : part));
      return [dt, dd];
    }));
    $("dossier").hidden = !lines.length;
    rows.sort((a, b) => (a.finding.severity === "error" ? 0 : 1) - (b.finding.severity === "error" ? 0 : 1));
    $("list").append(...rows.slice(0, 200).map((r) => row(r.finding, r.file)));
    const n = rows.length;
    $("summary").textContent = n ? `${n} ${n === 1 ? "thing gives" : "things give"} you away` : "Nothing found";
    const total = checked - problems.length;
    $("status").textContent = `${total} ${total === 1 ? "file" : "files"} checked on this device.` +
      (n > 200 ? " Showing the first 200 results." : "") + (problems.length ? ` Not checked: ${problems.slice(0, 5).join("; ")}.` : "");
    $("results").hidden = false;
  } catch (err) {
    ready = undefined;
    $("status").textContent = `The checker could not start in this browser (${err.message}). The command line tool below works everywhere.`;
  } finally {
    busy = false;
    document.querySelectorAll("#drop button").forEach((b) => (b.disabled = false));
  }
}

async function walk(entry, out) {
  if (SKIP.test(entry.fullPath + "/")) return;
  if (entry.isFile) {
    const blob = await new Promise((ok, no) => entry.file(ok, no));
    out.push({ path: entry.fullPath.slice(1), blob });
  } else {
    const reader = entry.createReader();
    for (;;) { // each call returns at most 100 entries
      const part = await new Promise((ok, no) => reader.readEntries(ok, no));
      if (!part.length) break;
      for (const child of part) await walk(child, out);
    }
  }
}

const fromInput = (input) => check([...input.files].map((f) => ({ path: f.webkitRelativePath || f.name, blob: f })));
for (const [button, input] of [["pick-files", "files"], ["pick-folder", "folder"]]) {
  $(button).onclick = () => $(input).click();
  $(input).onchange = () => { fromInput($(input)); $(input).value = ""; };
}
$("sample").onclick = async () => {
  const names = ["portfolio/deploy.sh", "portfolio/README.md", "portfolio/LICENSE", "portfolio/package-lock.json", "portfolio/authorized_keys", "portfolio/_config.yml", "secret-blog/cloud-init.yaml", "secret-blog/_config.yml", "secret-blog/PXL_20260216_212233456.jpg", "secret-blog/backup.sh",
    "secret-blog/notes.md"];
  check(await Promise.all(names.map(async (n) => ({ path: n, blob: await (await fetch("sample/" + n)).blob() }))));
};
addEventListener("dragover", (e) => { e.preventDefault(); $("drop").classList.add("over"); });
addEventListener("dragleave", (e) => { if (!e.relatedTarget) $("drop").classList.remove("over"); });
addEventListener("drop", async (e) => {
  e.preventDefault();
  $("drop").classList.remove("over");
  const entries = [...e.dataTransfer.items].map((i) => i.webkitGetAsEntry?.()).filter(Boolean);
  const files = [];
  for (const entry of entries) await walk(entry, files);
  check(files);
});
