/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'

export function serveKeyFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    const keyDirectory = path.resolve('encryptionkeys')
    const filePath = path.resolve(keyDirectory, file)
    if (file.length > 0 && !/[^A-Za-z0-9._-]/.test(file) && path.dirname(filePath) === keyDirectory) {
      res.sendFile(filePath)
    } else {
      res.status(403)
      next(new Error('Invalid file name!'))
    }
  }
}
