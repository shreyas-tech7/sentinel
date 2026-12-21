const express = require('express')
const router = express.Router()

router.get('/health', async (req, res) => {
  const response = await fetch('https://status.example.com/health')
  res.json({ ok: response.ok })
})

module.exports = router
