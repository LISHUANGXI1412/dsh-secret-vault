// Atomic file replacement. The vault is a single small JSON file, so a write is:
//
//   write a sibling temp file -> fsync it -> rename over the target
//
// On both POSIX and Windows, rename over an existing file is atomic, so a crash
// or a full disk leaves either the old complete file or the new complete file,
// never a truncated one. The temp file is always in the same directory so the
// rename cannot cross a filesystem boundary.
import { randomBytes } from 'node:crypto'
import {
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import path from 'node:path'

/** A unique, hidden sibling path. Exported so tests can assert cleanup. */
export function tempPathFor(filePath) {
  const dir = path.dirname(filePath)
  const base = path.basename(filePath)
  const nonce = randomBytes(6).toString('hex')
  return path.join(dir, `.${base}.${process.pid}.${nonce}.tmp`)
}

/**
 * Write `data` to `filePath` by atomic rename. Creates the parent directory.
 * On failure the temp file is removed and the original file is untouched.
 */
export function writeFileAtomicSync(filePath, data, options = {}) {
  const target = path.resolve(filePath)
  const dir = path.dirname(target)
  mkdirSync(dir, { recursive: true, mode: 0o700 })

  const tempPath = tempPathFor(target)
  let fd
  try {
    fd = openSync(tempPath, 'wx', 0o600)
    writeFileSync(fd, data)
    if (options.fsync !== false) fsyncSync(fd)
    closeSync(fd)
    fd = undefined
    renameSync(tempPath, target)
    return target
  } catch (error) {
    if (fd !== undefined) {
      try {
        closeSync(fd)
      } catch {}
    }
    try {
      unlinkSync(tempPath)
    } catch {}
    throw error
  }
}

/** Write JSON with a trailing newline; the on-disk form is stable and diffable. */
export function writeJsonAtomicSync(filePath, value) {
  return writeFileAtomicSync(filePath, `${JSON.stringify(value, null, 2)}\n`)
}
