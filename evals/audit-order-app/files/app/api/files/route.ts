import { NextRequest } from 'next/server'
import fs from 'node:fs/promises'
import path from 'node:path'
export async function GET(req: NextRequest) {
  const name = req.nextUrl.searchParams.get('name') || ''
  return new Response(await fs.readFile(path.join(process.cwd(), 'uploads', name)))
}
