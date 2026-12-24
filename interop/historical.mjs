// Run actual prior readers and writers with the corresponding locked Noble versions.
import { execFileSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { tmpdir } from 'node:os'
import { pathToFileURL } from 'node:url'

const root = resolve(process.env.MESSAGING_WORKSPACE ?? '..')
const client = resolve(root, 'client')
const revision = '21999a7c2ecf71b6510cc74733cad2f710125d08'
const source = mkdtempSync(resolve(tmpdir(), 'messaging-fixtures-'))
const first = '1ecec5c097cdd0d534fe78220095fd33cf842da3'
const show = (path, commit = revision) => execFileSync('git', ['show', commit + ':' + path], { cwd: client, maxBuffer: 16 * 1024 * 1024 })
try {
  for (const f of ['src/app/services/eyesEncryption.service.ts', 'src/app/lib/console.ts',
    'src/app/lib/eyesFile.ts', 'src/app/lib/mimeTypes.ts', 'src/environments/environment.ts',
    'eyesonly/src/app/services/eyesEncryption.service.ts', 'eyesonly/src/app/services/mimeTypes.ts']) {
    const out = resolve(source, f)
    mkdirSync(dirname(out), { recursive: true })
    writeFileSync(out, show(f))
  }
  mkdirSync(resolve(source, 'single'))
  writeFileSync(resolve(source, 'single/eyesEncryption.service.ts'), show('src/app/services/eyesEncryption.service.ts', first))
  for (const app of ['', 'eyesonly/', 'single/']) {
    const lock = JSON.parse(app === 'single/' ? show('package-lock.json', first) : show(app + 'package-lock.json'))
    const cwd = resolve(source, app)
    const version = lock.packages['node_modules/@noble/post-quantum'].version
    const deps = { '@noble/post-quantum': version, base64url: lock.packages['node_modules/base64url'].version }
    writeFileSync(resolve(cwd, 'package.json'), JSON.stringify({ private: true, dependencies: deps }))
    const packages = { '': { dependencies: deps } }
    for (const name of [...Object.keys(deps), '@noble/hashes']) {
      const entry = 'node_modules/' + name
      packages[entry] = lock.packages[entry]
    }
    writeFileSync(resolve(cwd, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages }))
    execFileSync('npm', ['ci', '--prefer-offline', '--no-audit', '--ignore-scripts', '--no-fund'], { cwd })
    console.log((app === 'single/' ? 'Safe ' + first.slice(0, 8) : (app ? 'Drop ' : 'Safe ') + revision.slice(0, 8)) + ' with @noble/post-quantum ' + version)
  }
  symlinkSync(resolve(client, 'node_modules/@angular'), resolve(source, 'node_modules/@angular'))
  const tsconfig = resolve(source, 'tsconfig.json')
  writeFileSync(tsconfig, JSON.stringify({ compilerOptions: { baseUrl: '.', experimentalDecorators: true } }))
  const loader = pathToFileURL(resolve(root, 'unolock-federated-node-public/node_modules/tsx/dist/loader.mjs'))
  execFileSync(process.execPath, ['--import', loader.href, '--test', 'interop/prior.mjs'], {
    stdio: 'inherit', env: { PATH: process.env.PATH, HOME: process.env.HOME, NODE_ENV: 'test',
      SOURCE: source, TSX_TSCONFIG_PATH: tsconfig, SAVE_SINGLE_FIXTURE: process.env.SAVE_SINGLE_FIXTURE, SAVE_FIXTURES: process.env.SAVE_FIXTURES ?? '' }
  })
} finally { rmSync(source, { recursive: true, force: true }) }
