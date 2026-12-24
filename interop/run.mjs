// Optional source comparisons. The published package and standalone tests have no host dependencies.
import { spawnSync } from 'node:child_process'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
const root = resolve(process.env.MESSAGING_WORKSPACE ?? '..')
const node = resolve(root, 'unolock-federated-node-public')
for (const [deployment, source] of [['managed', root], ['node', node]]) {
  const loader = pathToFileURL(resolve(node, 'node_modules/tsx/dist/loader.mjs'))
  const run = spawnSync(process.execPath, ['--import', loader.href, '--test', 'interop/hosts.mjs'], {
    stdio: 'inherit', env: { PATH: process.env.PATH, HOME: process.env.HOME, NODE_ENV: 'test',
      SOURCE: source, DEPLOYMENT: deployment, TSX_TSCONFIG_PATH: resolve(source, 'client/tsconfig.json') }
  })
  if (run.status !== 0) process.exitCode = 1
}
