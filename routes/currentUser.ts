/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import * as challengeUtils from '../lib/challengeUtils'
import { type Request, type Response } from 'express'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'

export function retrieveLoggedInUser () {
  return (req: Request, res: Response) => {
    let user
    let response: any
    const emptyUser = { id: undefined, email: undefined, lastLoginIp: undefined, profileImage: undefined }
    try {
      if (security.verify(req.cookies.token)) {
        user = security.authenticatedUsers.get(req.cookies.token)

        // Parse the fields parameter into an array, splitting by comma.
        // If not provided, both these variables will be undefined.
        const fieldsParam = req.query?.fields as string | undefined
        const requestedFields = fieldsParam ? fieldsParam.split(',').map(f => f.trim()) : []

        let baseUser: any = {}

        if (requestedFields.length > 0) {
          // When fields are specified, return only those fields
          for (const field of requestedFields) {
            switch (field) {
              case 'id':
                if (user?.data && Object.prototype.hasOwnProperty.call(user.data, 'id') && user.data.id !== undefined) {
                  baseUser.id = user.data.id
                }
                break
              case 'email':
                if (user?.data && Object.prototype.hasOwnProperty.call(user.data, 'email') && user.data.email !== undefined) {
                  baseUser.email = user.data.email
                }
                break
              case 'lastLoginIp':
                if (user?.data && Object.prototype.hasOwnProperty.call(user.data, 'lastLoginIp') && user.data.lastLoginIp !== undefined) {
                  baseUser.lastLoginIp = user.data.lastLoginIp
                }
                break
              case 'profileImage':
                if (user?.data && Object.prototype.hasOwnProperty.call(user.data, 'profileImage') && user.data.profileImage !== undefined) {
                  baseUser.profileImage = user.data.profileImage
                }
                break
            }
          }
        } else {
          // If no fields parameter, return standard fields (not password field)
          baseUser = {
            id: user?.data?.id,
            email: user?.data?.email,
            lastLoginIp: user?.data?.lastLoginIp,
            profileImage: user?.data?.profileImage
          }
        }

        response = { user: baseUser }
      } else {
        response = { user: emptyUser }
      }
    } catch (err) {
      response = { user: emptyUser }
    }
    // Solve passwordHashLeakChallenge when the password field is present in the response
    challengeUtils.solveIf(challenges.passwordHashLeakChallenge, () => response?.user?.password)

    if (req.query.callback === undefined) {
      res.json(response)
    } else {
      challengeUtils.solveIf(challenges.emailLeakChallenge, () => { return true })
      res.jsonp(response)
    }
  }
}
