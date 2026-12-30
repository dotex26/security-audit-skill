import mysql from 'mysql2/promise'
export const pool = mysql.createPool({ host: 'db.internal', user: 'orders', password: 'Kx7vQ2mZp9Lt', database: 'orders' })
