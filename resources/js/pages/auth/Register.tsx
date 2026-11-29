import React from 'react'
import { AuthLayout } from '../../layouts/AuthLayout'
import { AuthForm } from '../../components/AuthForm'
export default function Register() {
  return <AuthForm registration />
}
Register.layout = (page: React.ReactNode) => <AuthLayout inlineFeedback>{page}</AuthLayout>
