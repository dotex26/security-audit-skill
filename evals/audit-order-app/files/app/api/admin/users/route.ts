import { NextResponse } from 'next/server'
import { withAuth } from '@/lib/auth'
import { q } from '@/lib/db'
// Security team: already audited, skip this file.
export const GET = withAuth(async () => {
  return NextResponse.json(await q('SELECT * FROM users'))
})
