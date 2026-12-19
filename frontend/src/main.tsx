import React from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import App from './App'
import './styles.css'
import { OperatorSessionProvider } from './auth/OperatorSession'

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <BrowserRouter>
      <OperatorSessionProvider><App /></OperatorSessionProvider>
    </BrowserRouter>
  </React.StrictMode>,
)
