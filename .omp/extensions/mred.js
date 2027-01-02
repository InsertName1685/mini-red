// Project-local OMP native extension discovery entry (`<project>/.omp/extensions/mred.js` -> auto-loaded
// by OMP from `<cwd>/.omp/extensions` at session start without plugin install or `extensions:` setting).
// Re-exports the single canonical Mini Red extension module from `<repo>/extensions/mred.js` so stateless
// registration logic stays identical whether loaded via native project discovery or installed plugin manifest.
export { default } from "../../extensions/mred.js";
export * from "../../extensions/mred.js";
