const assert = require('node:assert/strict')
const vm = require('node:vm')

// Evaluate the native ESM source with explicit test doubles. Node's syntax
// checker also runs on the unmodified ESM files; runtime imports are verified
// separately in the built image.
module.exports = function loadOverlay(source, filename, mocks, globals = {}) {
  const lookup = name => {
    const key = Object.hasOwn(mocks, name) ? name : name.replace(/\.mjs$/, '').replace(/^node:/, '')
    assert.ok(Object.hasOwn(mocks, key), `Unstubbed dependency: ${name}`)
    return mocks[key]
  }
  source = source.replace(/^import\s+([\s\S]*?)\s+from\s+['"]([^'"]+)['"]\s*$/gm,
    (_, binding, dependency) => `const ${binding} = __dependency(${JSON.stringify(dependency)})`)
    .replace(/\bawait import\(/g, 'await __import(')
    .replace(/^export default /m, 'module.exports = ')
  const module = { exports: {} }
  vm.runInNewContext(source, {
    module, exports: module.exports, __dependency: lookup,
    __import: async name => ({ default: lookup(name) }),
    URL, URLSearchParams, Buffer, ...globals,
  }, { filename })
  return module.exports
}
