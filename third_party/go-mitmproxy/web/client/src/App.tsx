import React from 'react'
import Table from 'react-bootstrap/Table'
import Resizer from './components/Resizer'
import FlowPreview from './containers/FlowPreview'
import ViewFlow from './containers/ViewFlow'
import { journalPreview } from './utils/flow'
import { makeApp } from './journal/app'
import './App.css'
import './journal/journal.css'

export default makeApp(React, Table, Resizer, FlowPreview, ViewFlow, journalPreview)
