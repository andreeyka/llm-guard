import React from 'react'
import { ResizerItem } from '../components/ResizerItem'
import Findings from './Findings'
import { makeViewFlow } from '../journal/card'

export default makeViewFlow(React, ResizerItem, Findings)
