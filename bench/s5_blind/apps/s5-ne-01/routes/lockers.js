const express = require('express')
const db = require('../db')

const router = express.Router()

router.get('/lockers', (req, res) => {
  const code = req.query.code
  const sql = `SELECT id, size FROM lockers WHERE code = '${code}'`
  db.query(sql, (err, rows) => {
    if (err) return res.status(500).json({ error: 'query failed' })
    return res.json(rows)
  })
})

module.exports = router
