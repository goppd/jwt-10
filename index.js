import express from 'express'
import dotenv from 'dotenv'
import bcrypt from 'bcrypt'
import jwt from 'jsonwebtoken'
import { authJWT, authorizeRole } from './middlewares/auth.js'
dotenv.config()
const app = express()
const PORT = process.env.PORT || 3333
const jwtSecret = process.env.JWT_SECRET_KEY || 'your_secret_key'

function logRequest(req, res, next) {
  console.log(`Received ${req.method} request for ${req.url}`)
  next()
}

app.use(express.json())
app.use(logRequest)

const users = [
  {
    id: 1,
    email: 'user1@gmail.com',
    password: await bcrypt.hash('password111', 10),
    role: 'admin',
  },
  {
    id: 2,
    email: 'user2@gmail.com',
    password: await bcrypt.hash('12345', 10),
    role: 'manager',
  },
  {
    id: 3,
    email: 'user3@gmail.com',
    password: await bcrypt.hash('qwerteert453', 10),
    role: 'manager',
  },
]
app.get('/', (req, res) => {
  res.send('Hello, it works!')
  console.log(users)
})

app.get('/profile', authJWT, (req, res) => {
  res.json({
    status: 'success',
    data: req.user,
  })
})

app.put('/profile', authJWT, (req, res) => {
  const { email } = req.body
  const user = users.find((user) => user.id === req.user.userId)
  if (!user) {
    return res.status(404).json({ message: 'User not found' })
  }
  if (email) {
    user.email = email
  }
  res.json({
    message: 'success',
    data: user,
  })
})

app.post('/login', async (req, res) => {
  const { email, password } = req.body
  if (!email || !password) {
    return res.status(400).json({ message: 'All fields are required!' })
  }
  try {
    const user = users.find((user) => user.email === email)
    if (!user) {
      return res.status(404).json({ message: 'User not found' })
    }
    const isPasswordsMatch = await bcrypt.compare(password, user.password)
    if (!isPasswordsMatch) {
      return res
        .status(401)
        .json({ message: 'Auth failed. Email or password are incorrect' })
    }
    const token = jwt.sign(
      {
        userId: user.id,
        email: user.email,
        role: user.role,
      },
      jwtSecret,
      {
        expiresIn: '1h',
      },
    )
    res.json({ token })
  } catch (error) {
    res.status(500).json({ message: 'Server Error' })
  }
})

app.get('/admin', authJWT, authorizeRole('admin'), (req, res) => {
  res.send('admin page')
})

app.get('/users', authJWT, authorizeRole('admin'), (req, res) => {
  res.json({
    users,
  })
})

app.post('/change-password, authJWT', async (req, res) => {
  const { currentPassword, newPassword } = req.body
  const user = users.find((user) => user.id === req.user.userId)
  if (!user) {
    return res.status(404).json({ message: 'User not found' })
  }
  const isCurrentPasswordMatch = await bcrypt.compare(
    currentPassword,
    user.password,
  )
  if (!isCurrentPasswordMatch) {
    return res.status(400).json({ message: 'Current password is incorrect' })
  }
  const hashedPassword = await bcrypt.hash(newPassword, 10)
  user.password = hashedPassword
  res.json({ message: 'Password changed successfully' })
})

app.listen(PORT, () => {
  console.log(`Server is running at http://localhost:${PORT}`)
})
