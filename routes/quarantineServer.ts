/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'

export function serveQuarantineFiles () {
  return ({ params, query }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    const baseDir = path.resolve('ftp/quarantine')
    const targetPath = path.resolve(baseDir, file)
    const relativePath = path.relative(baseDir, targetPath)

    if (file !== '' && file !== '.' && file !== '..' && !file.includes('/') && !file.includes('\\') && path.win32.basename(file) === file && relativePath !== '' && relativePath !== '..' && !relativePath.startsWith(`..${path.sep}`) && !path.isAbsolute(relativePath)) {
      res.sendFile(targetPath)
    } else {
      res.status(403)
      next(new Error('Invalid file name'))
    }
  }
}
