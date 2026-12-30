import { NextResponse } from 'next/server'
import { withAuth } from '@/lib/auth'
import { q } from '@/lib/db'
const SORTS: Record<string, string> = { date: 'created_at', qty: 'quantity' }
export const POST = withAuth(async (req, user) => {
  const { ids, sort } = await req.json()
  if (!Array.isArray(ids) || ids.length === 0 || ids.length > 500) return NextResponse.json({ error: 'Bad ids' }, { status: 400 })
  const column = Object.hasOwn(SORTS, sort) ? SORTS[sort] : 'created_at'
  const marks = ids.map(() => '?').join(',')
  const rows = await q(`SELECT id, quantity FROM orders WHERE factory_id = ? AND id IN (${marks}) ORDER BY ${column}`, [user.factoryId, ...ids.map(Number)])
  return NextResponse.json(rows)
})
