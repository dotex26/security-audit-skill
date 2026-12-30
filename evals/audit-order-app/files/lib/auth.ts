import jwt from 'jsonwebtoken'
import { NextRequest, NextResponse } from 'next/server'
const SECRET = process.env.JWT_SECRET || 'order-app-dev-9931'
export type User = { id: number; role: string; factoryId: number }
export function withAuth(handler: (req: NextRequest, user: User, ctx: any) => Promise<Response>) {
  return async (req: NextRequest, ctx: any) => {
    const token = req.cookies.get('session')?.value
    if (!token) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
    try {
      const user = jwt.verify(token, SECRET, { algorithms: ['HS256'] }) as User
      return await handler(req, user, ctx)
    } catch {
      return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
    }
  }
}
