"""MyBatis Generator idioms (`${criterion.condition}`, `order by ${orderByClause}`) versus real `${}` use."""
from vulnscanner.analyzers.mybatis import MyBatisAnalyzer

_MBG = """<?xml version="1.0" encoding="UTF-8"?>
<mapper namespace="com.x.HelpMapper">
  <sql id="Example_Where_Clause">
    <where>
      <foreach collection="oredCriteria" item="criteria" separator="or">
        <foreach collection="criteria.criteria" item="criterion">
          <choose>
            <when test="criterion.singleValue">
              and ${criterion.condition} #{criterion.value}
            </when>
          </choose>
        </foreach>
      </foreach>
    </where>
  </sql>
  <select id="selectByExample" parameterType="com.x.HelpExample" resultMap="BaseResultMap">
    select * from help
    <if test="orderByClause != null">
      order by ${orderByClause}
    </if>
  </select>
</mapper>
"""


def _run(path, src):
    return [(f.rule_id, f.severity.value) for f in MyBatisAnalyzer().analyze(path, src)]


def test_generated_criterion_condition_is_not_reported():
    assert all("criterion" not in f.line_content for f in MyBatisAnalyzer().analyze("HelpMapper.xml", _MBG))


def test_generated_order_by_clause_is_low():
    assert _run("HelpMapper.xml", _MBG) == [("MYBATIS-001", "LOW")]


def test_hand_written_order_by_substitution_stays_high():
    src = ('<mapper namespace="a.B"><select id="s">select * from t order by ${sort}</select></mapper>')
    assert _run("B.xml", src) == [("MYBATIS-001", "HIGH")]


def test_hand_written_condition_substitution_is_still_reported():
    src = ('<mapper namespace="a.B"><select id="s">select * from t where ${condition}</select></mapper>')
    assert _run("B.xml", src) == [("MYBATIS-001", "MEDIUM")]


def test_constant_order_by_caller_is_not_reported():
    src = 'class S { void f(E example) { example.setOrderByClause("sort desc"); } }\n'
    assert _run("S.java", src) == []


def test_request_driven_order_by_caller_is_reported():
    src = 'class S { void f(E example, String sort) { example.setOrderByClause(sort); } }\n'
    assert _run("S.java", src) == [("MYBATIS-003", "MEDIUM")]


def test_generated_setter_declaration_is_not_a_call():
    src = 'public class E { public void setOrderByClause(String orderByClause) { this.orderByClause = orderByClause; } }\n'
    assert _run("E.java", src) == []
