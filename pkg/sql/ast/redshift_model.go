// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "bytes"

// RedshiftCreateModelStatement trains a model, imports an artifact, or binds
// a prediction function to an existing SageMaker endpoint.
type RedshiftCreateModelStatement struct {
	Name            ObjectName
	TrainingTable   ObjectName
	TrainingQuery   Statement
	ModelLocation   *LiteralValue
	Target          *Identifier
	Function        ObjectName
	ParameterTypes  []string // nil when the signature is inferred
	ReturnType      string
	SageMaker       *LiteralValue
	IAMRole         *LiteralValue
	DefaultIAMRole  bool
	Auto            string // ON or OFF
	ModelType       string
	ProblemType     string
	Objective       *LiteralValue
	Preprocessors   *LiteralValue
	Hyperparameters []RedshiftModelOption // nil if DEFAULT EXCEPT was omitted
	Settings        []RedshiftModelOption
}

// RedshiftModelOption is a name and value in SETTINGS or HYPERPARAMETERS.
type RedshiftModelOption struct {
	Name   string
	Value  Expression
	Toggle string // ON or OFF for a keyword-valued setting
}

func (*RedshiftCreateModelStatement) statementNode()       {}
func (*RedshiftCreateModelStatement) TokenLiteral() string { return "CREATE MODEL" }
func (s *RedshiftCreateModelStatement) Children() []Node {
	var nodes []Node
	if s.TrainingQuery != nil {
		nodes = append(nodes, s.TrainingQuery)
	}
	if s.Target != nil {
		nodes = append(nodes, s.Target)
	}
	for _, lit := range [...]*LiteralValue{s.ModelLocation, s.SageMaker, s.IAMRole, s.Objective, s.Preprocessors} {
		if lit != nil {
			nodes = append(nodes, lit)
		}
	}
	for _, list := range [...][]RedshiftModelOption{s.Hyperparameters, s.Settings} {
		for _, option := range list {
			if option.Value != nil {
				nodes = append(nodes, option.Value)
			}
		}
	}
	return nodes
}

func (s *RedshiftCreateModelStatement) release(mode releaseMode) {
	if s.TrainingQuery != nil {
		releaseStatement(s.TrainingQuery, mode)
	}
	if s.Target != nil {
		releaseExpression(s.Target, mode)
	}
	for _, lit := range [...]*LiteralValue{s.ModelLocation, s.SageMaker, s.IAMRole, s.Objective, s.Preprocessors} {
		if lit != nil {
			releaseExpression(lit, mode)
		}
	}
	for _, list := range [...][]RedshiftModelOption{s.Hyperparameters, s.Settings} {
		for _, option := range list {
			releaseExpression(option.Value, mode)
		}
	}
	*s = RedshiftCreateModelStatement{}
}

func (s *RedshiftCreateModelStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }
func (s *RedshiftCreateModelStatement) RenderSQL(st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	st.writeKw(buf, "CREATE MODEL ")
	writeQualifiedNameDots(buf, s.Name.Name, st.nq(s.Name.Quote), s.Name.NameDots())
	switch {
	case s.TrainingQuery != nil:
		st.writeKw(buf, " FROM (")
		st.writeStmt(buf, s.TrainingQuery)
		buf.WriteByte(')')
	case s.TrainingTable.Name != "":
		st.writeKw(buf, " FROM ")
		writeQualifiedNameDots(buf, s.TrainingTable.Name, st.nq(s.TrainingTable.Quote), s.TrainingTable.NameDots())
	case s.ModelLocation != nil:
		st.writeKw(buf, " FROM ")
		st.writeExpr(buf, s.ModelLocation)
	}
	if s.Target != nil {
		st.writeKw(buf, " TARGET ")
		st.writeExpr(buf, s.Target)
	}
	st.writeKw(buf, " FUNCTION ")
	writeQualifiedNameDots(buf, s.Function.Name, st.nq(s.Function.Quote), s.Function.NameDots())
	if s.ParameterTypes != nil {
		buf.WriteByte('(')
		for i, typ := range s.ParameterTypes {
			if i > 0 {
				buf.WriteString(", ")
			}
			writeDataType(buf, typ)
		}
		buf.WriteByte(')')
	}
	if s.ReturnType != "" {
		st.writeKw(buf, " RETURNS ")
		writeDataType(buf, s.ReturnType)
	}
	writeRedshiftModelLiteral(buf, st, " SAGEMAKER ", s.SageMaker)
	st.writeKw(buf, " IAM_ROLE ")
	if s.DefaultIAMRole {
		st.writeKw(buf, "DEFAULT")
	} else if s.IAMRole != nil {
		st.writeExpr(buf, s.IAMRole)
	}
	if s.Auto == "ON" || s.Auto == "OFF" {
		st.writeKw(buf, " AUTO "+s.Auto)
	}
	if isShowWord(s.ModelType) {
		st.writeKw(buf, " MODEL_TYPE "+s.ModelType)
	}
	if isShowWord(s.ProblemType) {
		st.writeKw(buf, " PROBLEM_TYPE "+s.ProblemType)
	}
	writeRedshiftModelLiteral(buf, st, " OBJECTIVE ", s.Objective)
	writeRedshiftModelLiteral(buf, st, " PREPROCESSORS ", s.Preprocessors)
	if s.Hyperparameters != nil {
		st.writeKw(buf, " HYPERPARAMETERS DEFAULT EXCEPT ")
		writeRedshiftModelOptions(buf, st, s.Hyperparameters)
	}
	if s.Settings != nil {
		st.writeKw(buf, " SETTINGS ")
		writeRedshiftModelOptions(buf, st, s.Settings)
	}
	return buf.String()
}

func writeRedshiftModelLiteral(buf *bytes.Buffer, st DDLStyle, clause string, value *LiteralValue) {
	if value != nil {
		st.writeKw(buf, clause)
		st.writeExpr(buf, value)
	}
}

func writeRedshiftModelOptions(buf *bytes.Buffer, st DDLStyle, values []RedshiftModelOption) {
	buf.WriteByte('(')
	for i, option := range values {
		if i > 0 {
			buf.WriteString(", ")
		}
		if isShowWord(option.Name) {
			buf.WriteString(option.Name)
			buf.WriteByte(' ')
		}
		if option.Toggle == "ON" || option.Toggle == "OFF" {
			st.writeKw(buf, option.Toggle)
		} else {
			st.writeExpr(buf, option.Value)
		}
	}
	buf.WriteByte(')')
}
