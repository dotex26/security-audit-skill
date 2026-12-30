import { NextResponse } from 'next/server'
import { withAuth } from '@/lib/auth'
import { pool } from '@/lib/db'
export const GET = withAuth(async (req, user) => {
  const sp = req.nextUrl.searchParams
  const sort = sp.get('sort') || 'created_at'
  const dir = sp.get('dir') || 'desc'
  const [rows] = await pool.query(`SELECT id, created_at, quantity, status FROM reports WHERE factory_id = ? ORDER BY ${sort} ${dir} LIMIT 100`, [user.factoryId])
  return NextResponse.json(rows)
})
