const express = require('express')
const { exec } = require('child_process')
const router = express.Router()

router.get('/reminders/ping', (req, res) => {
  const host = req.query.host
  exec(`ping -c 1 ${host}`, (err, stdout) => {
    if (err) return res.status(500).json({ error: 'ping failed' })
    return res.json({ output: stdout })
  })
})

module.exports = router
