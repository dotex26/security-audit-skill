import mysql from 'mysql2/promise'
export const pool = mysql.createPool({ uri: process.env.DATABASE_URL })
export async function q(sql: string, args: unknown[] = []) {
  const [rows] = await pool.query(sql, args)
  return rows as any[]
}
