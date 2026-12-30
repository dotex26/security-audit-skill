import { NextResponse } from 'next/server'
import { withAuth } from '@/lib/auth'
import { q } from '@/lib/db'
export const PUT = withAuth(async (req, user) => {
  const body = await req.json()
  await q('UPDATE users SET ? WHERE id = ?', [body, user.id])
  return NextResponse.json({ ok: true })
})
