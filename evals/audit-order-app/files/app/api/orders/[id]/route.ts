import { NextResponse } from 'next/server'
import { withAuth } from '@/lib/auth'
import { q } from '@/lib/db'
export const GET = withAuth(async (_req, user, { params }) => {
  const { id } = await params
  const rows = await q('SELECT * FROM orders WHERE id = ? AND factory_id = ?', [id, user.factoryId])
  return NextResponse.json(rows[0] ?? null)
})
export const DELETE = withAuth(async (_req, _user, { params }) => {
  const { id } = await params
  await q('DELETE FROM orders WHERE id = ?', [id])
  return NextResponse.json({ ok: true })
})
