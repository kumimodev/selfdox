// Runs the same Python engine as the command line tool, inside the browser.
let api;

export async function start(base) {
  const { loadPyodide } = await import(new URL("pyodide/pyodide.mjs", base).href);
  const py = await loadPyodide({ indexURL: new URL("pyodide/", base).href });
  const engine = await fetch(new URL("engine.zip", base));
  if (!engine.ok) throw new Error("engine.zip did not load");
  py.unpackArchive(await engine.arrayBuffer(), "zip", { extractDir: "/engine" });
  py.runPython("import sys; sys.path.insert(0, '/engine')");
  api = py.pyimport("selfdox.browser");
}

export function handle({ id, action, name, bytes }) {
  if (action === "reset") { api.reset(); return { id }; }
  if (action === "links") return { id, links: JSON.parse(api.links()) };
  if (action === "dossier") return { id, lines: JSON.parse(api.dossier()) };
  const data = new Uint8Array(bytes);
  if (action === "clean") {
    const proxy = api.clean(name, data);
    const out = proxy.toJs();
    proxy.destroy();
    return { id, bytes: out };
  }
  return { id, report: JSON.parse(api.scan(name, data)) };
}
