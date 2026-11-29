import React from 'react'
import { AuthLayout } from '../../layouts/AuthLayout'
import { AuthForm } from '../../components/AuthForm'
export default function Login() {
  return <AuthForm registration={false} />
}
Login.layout = (page: React.ReactNode) => <AuthLayout inlineFeedback>{page}</AuthLayout>
