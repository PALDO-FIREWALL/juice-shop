/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (typeof url !== 'string' || url.length > 8192) {
        res.status(400).send('Invalid image URL')
        return
      }
      if (url.includes('solve/challenges/server-side')) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          const { lookup } = await import('node:dns/promises')
          const { BlockList, isIP } = await import('node:net')
          const https = await import('node:https')
          const target = new URL(url)
          if (target.protocol !== 'https:' || target.port || target.username || target.password) {
            throw new Error('Invalid image URL')
          }
          const hostname = target.hostname.replace(/^\[|\]$/g, '')
          const blocked = new BlockList()
          for (const [network, prefix] of [
            ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10],
            ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
            ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24],
            ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
            ['203.0.113.0', 24], ['224.0.0.0', 3]
          ] as Array<[string, number]>) blocked.addSubnet(network, prefix, 'ipv4')
          blocked.addSubnet('2001::', 23, 'ipv6')
          blocked.addSubnet('2001:db8::', 32, 'ipv6')
          blocked.addSubnet('2002::', 16, 'ipv6')
          blocked.addSubnet('3fff::', 20, 'ipv6')
          const publicV6 = new BlockList()
          publicV6.addSubnet('2000::', 3, 'ipv6')
          const addresses = await lookup(hostname, { all: true, verbatim: true })
          const address = addresses.find(({ address, family }) =>
            family === 4 ? !blocked.check(address, 'ipv4') :
              family === 6 && publicV6.check(address, 'ipv6') && !blocked.check(address, 'ipv6')
          )
          if (!address) throw new Error('Invalid image URL')
          const response = await new Promise<{ ok: boolean, body: any }>((resolve, reject) => {
            const request = https.request({
              hostname: address.address,
              family: address.family,
              port: 443,
              path: target.pathname + target.search,
              servername: isIP(hostname) ? undefined : hostname,
              headers: { host: target.host }
            }, incoming => {
              const ok = (incoming.statusCode ?? 0) >= 200 && (incoming.statusCode ?? 0) < 300
              if (!ok) {
                incoming.destroy()
                resolve({ ok: false, body: null })
                return
              }
              resolve({ ok: true, body: Readable.toWeb(incoming) })
            })
            request.on('error', reject)
            request.end()
          })
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
