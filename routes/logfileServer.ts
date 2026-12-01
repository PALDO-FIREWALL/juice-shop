/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { realpath } from 'node:fs'
import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'

export function serveLogFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    if (file === '.' || file === '..' || ['/', '\\', ':', '\0'].some(char => file.includes(char))) {
      res.status(403)
      next(new Error('Invalid file name'))
      return
    }

    const handleError = (err: NodeJS.ErrnoException) => {
      if (err.code === 'ENOENT' || err.code === 'ENOTDIR') res.status(404)
      else if (err.code === 'EACCES') res.status(403)
      next(err)
    }

    realpath(path.resolve('logs'), (err, logsDir) => {
      if (err) return handleError(err)
      realpath(path.resolve(logsDir, file), (fileErr, resolvedFile) => {
        if (fileErr) return handleError(fileErr)
        const relative = path.relative(logsDir, resolvedFile)
        if (!relative || relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
          res.status(403)
          next(new Error('File must be inside the logs directory'))
          return
        }
        res.sendFile(resolvedFile)
      })
    })
  }
}
