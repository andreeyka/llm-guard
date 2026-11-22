import React from 'react'
import Table from 'react-bootstrap/Table'
import Resizer from './components/Resizer'
import ViewFlow from './containers/ViewFlow'
import { makeApp } from './journal/app'
import './App.css'
import './journal/journal.css'

export default makeApp(React, Table, Resizer, ViewFlow)
