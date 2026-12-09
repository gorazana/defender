import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { OWNER } from '@tests/e2e/fixtures'
// Published at modules/access/tests/e2e/ in the application (ADR-23 R59.6).
import { moduleDirectories, projectRoot } from '../../../../scripts/module-discovery.mjs'
import { LANDLORD } from './identities'

/**
 * Whether the application serves an installation realm (ADR-23 R63.1): a
 * module's module.json provides tenancy.tenants, mirroring the Go rule
 * (installationServed). Without one (Defender alone), every host reaches the
 * one tenant and OWNER, its owner, is the administrator on both hosts.
 */
export function servesInstallationRealm(): boolean {
  return Object.values(moduleDirectories()).some((directory) => {
    const manifest = join(projectRoot, directory as string, 'module.json')
    if (!existsSync(manifest)) return false
    const provides = (JSON.parse(readFileSync(manifest, 'utf8')) as { provides?: { capability?: string }[] }).provides ?? []
    return provides.some((entry) => entry.capability === 'tenancy.tenants')
  })
}

/** The account the `landlord` session signed in: LANDLORD, or OWNER for Defender alone. */
export function landlordAccount(): { email: string; name: string } {
  return servesInstallationRealm() ? LANDLORD : OWNER
}
